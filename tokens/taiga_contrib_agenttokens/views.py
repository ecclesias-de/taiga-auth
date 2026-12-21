"""Endpoints under /api/v1/auth-ext/tokens/ (JWT only – agent tokens are locked here)."""
import time

from django.apps import apps
from django.db import transaction
from django.utils.translation import gettext as _

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView
from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.models import UserAuthPolicy
from taiga_contrib_authcore.netutil import client_ip
from taiga_contrib_authcore.policy import get_policy

from taiga.users.services import get_user_photo_url

from . import agents, services
from .exchange import ExchangedAuth
from .models import AccessToken, AgentTwin, TwinProjectState


def _serialize(t):
    return {"id": t.id, "name": t.name, "prefix": f"tgat_{t.prefix}", "user": {"id": t.user_id,
            "username": t.user.username, "full_name": t.user.get_full_name()},
            "allow_human": t.allow_human, "default_actor": t.default_actor, "actors": t.actors,
            "twin": _twin_brief(t.twin) if t.twin_id else None,
            "scopes": t.scopes, "allowed_paths": t.allowed_paths, "allowed_project_ids": t.allowed_project_ids,
            "expires_at": t.expires_at, "created_at": t.created_at, "last_used_at": t.last_used_at,
            "last_used_ip": t.last_used_ip, "revoked_at": t.revoked_at, "active": t.is_active}


def _twin_brief(rel):
    return {"id": rel.id, "name": rel.name, "username": rel.twin.username, "full_name": rel.twin.get_full_name(),
            "active": rel.active}


def _twin_full(rel):
    from django.apps import apps as _apps
    Membership = _apps.get_model("projects", "Membership")
    Project = _apps.get_model("projects", "Project")
    own = {m.project_id: m for m in Membership.objects.filter(user=rel.owner)}
    tw = {m.project_id: m for m in Membership.objects.select_related("role").filter(user=rel.twin)}
    states = {s.project_id: s.state for s in TwinProjectState.objects.filter(twin=rel)}
    projects = []
    for p in Project.objects.filter(pk__in=set(own) | set(tw)).order_by("name"):
        m = tw.get(p.id)
        projects.append({"id": p.id, "name": p.name, "slug": p.slug,
                         "state": "member" if m else states.get(p.id, "none"),
                         "role": m.role.name if m and m.role else None})
    d = _twin_brief(rel)
    d.update(email=rel.twin.email, mail_mode=rel.mail_mode, effective_mail_mode=agents.mail_mode(rel),
             act_id=rel.act_id, photo=get_user_photo_url(rel.twin), projects=projects)
    return d


class _JwtOnly(APIView):
    def _user(self, request):
        if not request.user or not request.user.is_authenticated or \
                isinstance(request.auth, (AccessToken, ExchangedAuth)) or agents.is_twin(request.user):
            raise exc.NotAuthenticated()
        return request.user

    def _twin(self, user, pk):
        rel = AgentTwin.objects.select_related("twin", "owner").filter(pk=pk, owner=user).first()
        if rel is None:
            raise exc.NotFound()
        return rel


def proof_mode(pol, claims):
    """How this session proves "fresh": "idp" (fresh IdP login) or "local_mfa" (TOTP code).
    IdP accounts with allow_local that signed in locally (tam=local_mfa) prove with TOTP."""
    if pol is None:
        return None
    if pol.mode == UserAuthPolicy.MODE_LOCAL_MFA:
        return "local_mfa"
    if pol.mode == UserAuthPolicy.MODE_IDP:
        return "local_mfa" if pol.allow_local and claims.get("tam") == "local_mfa" else "idp"
    return None


def assert_fresh_proof(request, user):
    """local_mfa: current TOTP code. idp: IdP login at most FRESH_AUTH_SECONDS ago (JWT claim
    auth_time, comes from the IdP's ID token). Everything else: not allowed."""
    pol = get_policy(user)
    claims = getattr(request.auth, "payload", {}) or {}
    mode = proof_mode(pol, claims)
    if mode is None:
        raise exc.PermissionDenied(_("This account may not create tokens."))
    if mode == "idp":
        age = time.time() - int(claims.get("auth_time") or 0)
        if not str(claims.get("tam", "")).startswith("idp:") or age > conf.get("FRESH_AUTH_SECONDS"):
            audit.record("token_create_denied", request=request, user=user, success=False, reason="not_fresh",
                         age=int(age))
            raise exc.PermissionDenied({"code": "reauth_required",
                                        "_error_message": _("Please sign in again with your company login "
                                                            "(at most 10 minutes ago).")})
        return "idp_fresh"
    # local_mfa: TOTP via the mfa plugin (with lockout)
    if not apps.is_installed("taiga_contrib_mfa"):
        raise exc.PermissionDenied(_("Creating tokens for local accounts requires the mfa plugin."))
    from taiga_contrib_mfa import throttle, totp
    keys = throttle.keys(user=user, ip=client_ip(request))
    throttle.assert_not_locked(keys)
    dev = totp.confirmed_device(user)
    if dev is None or not totp.verify(dev, request.DATA.get("totp_code")):
        throttle.fail(keys)
        audit.record("token_create_denied", request=request, user=user, success=False, reason="totp")
        raise exc.PermissionDenied({"code": "totp_required", "_error_message": _("Invalid or missing TOTP code.")})
    throttle.success(keys)
    return "totp"


def _config():
    return {"agents": agents.enabled(), "max_days": conf.get("TOKEN_MAX_DAYS"),
            "agent_max_days": conf.get("AGENT_TOKEN_MAX_DAYS"), "max_twins": conf.get("AGENT_MAX_TWINS"),
            "agent_static_tokens": bool(conf.get("AGENT_STATIC_TOKENS")), "mail_default": conf.get("AGENT_MAIL")}


class TokenList(_JwtOnly):
    def get(self, request, *args, **kwargs):
        user = self._user(request)
        toks = AccessToken.objects.select_related("user", "twin", "twin__twin").filter(user=user)
        pol = get_policy(user)
        return response.Ok(dict(
            _config(),
            mode=proof_mode(pol, getattr(request.auth, "payload", {}) or {}),
            idp=pol.idp.slug if pol and pol.idp_id else None,
            twins=[_twin_full(r) for r in services.own_twins(user)] if agents.enabled() else [],
            tokens=[_serialize(t) for t in toks]))

    def post(self, request, *args, **kwargs):
        """{name, scopes, expires_in_days, act_as: human|agent|both, twin_id | new_twin_name, totp_code}
        Without X-Taiga-Actor a token with an agent acts as the agent (no choice, `default_actor` is ignored)."""
        user = self._user(request)
        d = request.DATA
        name = (d.get("name") or "").strip()
        if not name:
            raise exc.WrongArguments(_("Name is required."))
        act_as = d.get("act_as") or "human"
        if act_as not in ("human", "agent", "both"):
            raise exc.WrongArguments(_("Unknown identity."))
        twin = None
        if act_as != "human":
            if not agents.enabled() or not conf.get("AGENT_STATIC_TOKENS"):
                raise exc.WrongArguments(_("Agents are not enabled on this Taiga instance."))
            if d.get("twin_id"):
                twin = self._twin(user, d.get("twin_id"))
                if not twin.active:
                    raise exc.WrongArguments(_("This agent has been removed."))
            elif not (d.get("new_twin_name") or "").strip():
                raise exc.WrongArguments(_("Please choose an agent."))
        proof = assert_fresh_proof(request, user)
        try:
            with transaction.atomic():
                if act_as != "human" and twin is None:
                    twin = agents.create_twin(user, d.get("new_twin_name"), by=user, request=request)
                tok, plain = services.create_token(
                    creator=user, name=name, scopes=d.get("scopes") or ["read"],
                    expires_in_days=d.get("expires_in_days") or 30, allow_human=act_as != "agent", twin=twin,
                    allowed_paths=d.get("allowed_paths"),
                    allowed_project_ids=d.get("allowed_project_ids"), request=request)
        except ValueError as e:
            raise exc.WrongArguments(str(e))
        body = _serialize(tok)
        body.update(token=plain, proof=proof)
        return response.Created(body)


class TokenRevoke(_JwtOnly):
    def post(self, request, pk=None, *args, **kwargs):
        user = self._user(request)
        tok = AccessToken.objects.select_related("user", "twin", "twin__twin").filter(pk=pk, user=user).first()
        if tok is None:
            raise exc.NotFound()
        services.revoke(tok, user, request=request)
        return response.Ok(_serialize(tok))


class TwinList(_JwtOnly):
    def get(self, request, *args, **kwargs):
        user = self._user(request)
        return response.Ok({"agents": agents.enabled(),
                            "twins": [_twin_full(r) for r in services.own_twins(user)]})

    def post(self, request, *args, **kwargs):
        user = self._user(request)
        try:
            rel = agents.create_twin(user, request.DATA.get("name"), by=user, request=request)
        except ValueError as e:
            raise exc.WrongArguments(str(e))
        return response.Created(_twin_full(rel))


class TwinDetail(_JwtOnly):
    def patch(self, request, pk=None, *args, **kwargs):
        """{mail_mode, email, act_id}"""
        user = self._user(request)
        rel = self._twin(user, pk)
        if not rel.active:
            raise exc.WrongArguments(_("This agent has been removed."))
        d = request.DATA
        try:
            if "mail_mode" in d or "email" in d:
                agents.set_mail(rel, d.get("mail_mode", rel.mail_mode), d.get("email"), by=user, request=request)
            if "act_id" in d:
                act_id = (d.get("act_id") or "").strip()[:255]
                if act_id and AgentTwin.objects.filter(owner=user, act_id=act_id).exclude(pk=rel.pk).exists():
                    raise ValueError(_("Another agent already uses this identifier."))
                rel.act_id = act_id
                rel.save(update_fields=["act_id"])
        except ValueError as e:
            raise exc.WrongArguments(str(e))
        return response.Ok(_twin_full(rel))


class TwinDeactivate(_JwtOnly):
    def post(self, request, pk=None, *args, **kwargs):
        user = self._user(request)
        rel = self._twin(user, pk)
        agents.deactivate_twin(rel, by=user, request=request)
        return response.Ok(_twin_brief(rel))


class ProjectAgents(_JwtOnly):
    """Project admin page "Agents": default agent role, twins of the project and their state."""

    def _project(self, request, pk):
        from django.apps import apps as _apps
        from taiga.permissions.services import is_project_admin
        user = self._user(request)
        project = _apps.get_model("projects", "Project").objects.filter(pk=pk).first()
        if project is None or not (is_project_admin(user, project) or project.owner_id == user.id):
            raise exc.PermissionDenied(_("Only project admins can manage agents."))
        return user, project

    def _body(self, project):
        from django.apps import apps as _apps
        Membership = _apps.get_model("projects", "Membership")
        default = agents.ensure_agent_role(project) if agents.enabled() else None
        members = {m.user_id: m for m in Membership.objects.select_related("role").filter(
            project=project, user__isnull=False)}
        twins = []
        rels = AgentTwin.objects.select_related("twin", "owner").filter(owner_id__in=members.keys(), active=True)
        states = {s.twin_id: s for s in TwinProjectState.objects.filter(project=project)}
        for rel in rels.order_by("owner__full_name", "name"):
            m = members.get(rel.twin_id)
            st = states.get(rel.id)
            twins.append(dict(_twin_brief(rel), owner=rel.owner.get_full_name() or rel.owner.username,
                              state="member" if m else (st.state if st else "none"),
                              role=m.role.name if m and m.role else None))
        return {"agents": agents.enabled(), "default_role_id": default.id if default else None,
                "roles": [{"id": r.id, "name": r.name} for r in project.roles.order_by("order", "name")],
                "twins": twins}

    def get(self, request, pk=None, *args, **kwargs):
        _user, project = self._project(request, pk)
        return response.Ok(self._body(project))

    def put(self, request, pk=None, *args, **kwargs):
        from .models import ProjectAgentSettings
        user, project = self._project(request, pk)
        if not agents.enabled():
            raise exc.WrongArguments(_("Agents are not enabled on this Taiga instance."))
        role = project.roles.filter(pk=request.DATA.get("default_role_id") or 0).first()
        if role is None:
            raise exc.WrongArguments(_("Unknown role."))
        if agents.has_admin_permissions(role):
            raise exc.WrongArguments(_("Agents never get administrative permissions; choose a role without them."))
        ProjectAgentSettings.objects.update_or_create(project=project, defaults={"default_role": role})
        audit.record("agent_default_role", request=request, user=user, project=project.slug, role=role.name)
        agents.sync_project(project)
        return response.Ok(self._body(project))


class ProjectAgentRestore(ProjectAgents):
    def post(self, request, pk=None, twin_id=None, *args, **kwargs):
        user, project = self._project(request, pk)
        rel = AgentTwin.objects.select_related("twin", "owner").filter(pk=twin_id).first()
        if rel is None:
            raise exc.NotFound()
        TwinProjectState.objects.filter(project=project, twin=rel).delete()
        audit.record("twin_restored", request=request, user=rel.twin, project=project.slug, by=user.username)
        agents.sync_twin_project(rel, project)
        return response.Ok(self._body(project))
