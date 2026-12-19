"""Endpoints under /api/v1/auth-ext/tokens/ (JWT only – agent tokens are locked here)."""
import time

from django.apps import apps
from django.utils.translation import gettext as _

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView
from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.models import UserAuthPolicy
from taiga_contrib_authcore.netutil import client_ip
from taiga_contrib_authcore.policy import get_policy

from . import services
from .models import AccessToken


def _serialize(t):
    return {"id": t.id, "name": t.name, "prefix": f"tgat_{t.prefix}", "user": {"id": t.user_id,
            "username": t.user.username, "full_name": t.user.get_full_name()},
            "scopes": t.scopes, "allowed_paths": t.allowed_paths, "allowed_project_ids": t.allowed_project_ids,
            "expires_at": t.expires_at, "created_at": t.created_at, "last_used_at": t.last_used_at,
            "last_used_ip": t.last_used_ip, "revoked_at": t.revoked_at, "active": t.is_active}


class _JwtOnly(APIView):
    def _user(self, request):
        if not request.user or not request.user.is_authenticated or isinstance(request.auth, AccessToken):
            raise exc.NotAuthenticated()
        return request.user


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


class TokenList(_JwtOnly):
    def get(self, request, *args, **kwargs):
        user = self._user(request)
        targets = services.token_targets(user)
        toks = AccessToken.objects.select_related("user").filter(user__in=targets)
        return response.Ok({
            "targets": [{"id": u.id, "username": u.username, "full_name": u.get_full_name()} for u in targets],
            "max_days": conf.get("AGENT_TOKEN_MAX_DAYS"),
            "mode": proof_mode(get_policy(user), getattr(request.auth, "payload", {}) or {}),
            "idp": (lambda p: p.idp.slug if p and p.idp_id else None)(get_policy(user)),
            "tokens": [_serialize(t) for t in toks]})

    def post(self, request, *args, **kwargs):
        user = self._user(request)
        d = request.DATA
        targets = {u.id: u for u in services.token_targets(user)}
        try:
            target = targets[int(d.get("user_id") or user.id)]
        except (KeyError, ValueError, TypeError):
            raise exc.PermissionDenied(_("Tokens only for yourself or your own twins."))
        name = (d.get("name") or "").strip()
        if not name:
            raise exc.WrongArguments(_("Name is required."))
        proof = assert_fresh_proof(request, user)
        try:
            tok, plain = services.create_token(
                creator=user, target=target, name=name, scopes=d.get("scopes") or ["read"],
                expires_in_days=d.get("expires_in_days") or 30, allowed_paths=d.get("allowed_paths"),
                allowed_project_ids=d.get("allowed_project_ids"), request=request)
        except ValueError as e:
            raise exc.WrongArguments(str(e))
        body = _serialize(tok)
        body.update(token=plain, proof=proof)
        return response.Created(body)


class TokenRevoke(_JwtOnly):
    def post(self, request, pk=None, *args, **kwargs):
        user = self._user(request)
        tok = AccessToken.objects.select_related("user").filter(
            pk=pk, user__in=services.token_targets(user)).first()
        if tok is None:
            raise exc.NotFound()
        services.revoke(tok, user, request=request)
        return response.Ok(_serialize(tok))
