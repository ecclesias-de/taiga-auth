"""AgentTokenAuthentication: `Authorization: Bearer tgat_<prefix>_<secret>`.

Comes BEFORE PolicyJWTAuthentication. Returns None for everything else, so the JWT check
takes over. Enforces scope, paths and (best effort) projects directly in authenticate().

A token belongs to a human. Per request it acts as the human or as the token's twin
(X-Taiga-Actor, see actor.py); the actual permissions are Taiga's roles of the acting account.

Limitation of allowed_project_ids: Taiga passes project IDs inconsistently (query `project`,
body `project`, or only implicitly via the object of a detail URL). Checked here: query
parameters `project`/`project_id` and body `project`. Detail URLs without these parameters
CANNOT be checked here, so the real boundary is the twin's membership.
"""
import json
from datetime import timedelta

from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from taiga.base import exceptions as exc
from taiga.base.api.authentication import BaseAuthentication

READ_METHODS = ("GET", "HEAD", "OPTIONS")
USE_UPDATE_INTERVAL = timedelta(minutes=1)
USE_AUDIT_INTERVAL = timedelta(hours=1)
TOKEN_MODES = ("service", "idp", "local_mfa")  # breakglass: no tokens


def _raw_request(request):
    return getattr(request, "_request", request)


class AgentTokenAuthentication(BaseAuthentication):
    www_authenticate_realm = "api"

    def authenticate_header(self, request):
        return 'Bearer realm="api"'

    def authenticate(self, request):
        from taiga_contrib_authcore import audit
        from taiga_contrib_authcore.netutil import client_ip
        from taiga_contrib_authcore import conf
        from taiga_contrib_authcore.policy import get_policy
        from .actor import AGENT, HUMAN, bind, check_networks, not_allowed, requested_actor, twin_usable
        from .models import PREFIX, AccessToken
        from .rules import is_allowed

        raw = _raw_request(request)
        header = raw.META.get("HTTP_AUTHORIZATION", "")
        if isinstance(header, bytes):
            header = header.decode("latin-1")
        parts = header.split()
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1].startswith(PREFIX):
            return None
        body = parts[1][len(PREFIX):]
        prefix, _sep, secret = body.partition("_")
        tok = AccessToken.objects.select_related("user", "twin", "twin__twin", "twin__owner").filter(prefix=prefix).first() if len(prefix) == 8 else None
        if tok is None or not secret or not tok.check_secret(secret):
            raise exc.AuthenticationFailed(_("Invalid token."))
        if tok.revoked_at is not None or tok.expires_at <= timezone.now():
            raise exc.AuthenticationFailed(_("Token expired or revoked."))
        user = tok.user
        pol = get_policy(user)
        if not user.is_active or getattr(user, "is_system", False) or pol is None or pol.mode not in TOKEN_MODES:
            raise exc.AuthenticationFailed(_("Invalid token."))

        actor = requested_actor(raw, AGENT if tok.twin_id else HUMAN)  # never the human by default
        if actor not in tok.actors:
            raise not_allowed(actor)
        rel = None
        acting = user
        if actor == AGENT:
            rel = tok.twin
            if not conf.get("AGENT_STATIC_TOKENS") or not twin_usable(rel):
                raise exc.AuthenticationFailed(_("Agent not available."))
            acting = rel.twin
        check_networks(request, user, actor == AGENT, "agent_token")

        method = raw.method.upper()
        if "write" not in (tok.scopes or []) and method not in READ_METHODS:
            raise exc.PermissionDenied(_("Token scope 'read' does not allow this method."))
        path = raw.path
        if not is_allowed(path, method, tok.allowed_paths):
            raise exc.PermissionDenied(_("Path not allowed for access tokens."))
        if tok.allowed_project_ids:
            self._check_projects(raw, tok.allowed_project_ids)

        now = timezone.now()
        if tok.last_used_at is None or tok.last_used_at < now - USE_UPDATE_INTERVAL:
            ip = client_ip(request)
            if tok.last_used_at is None or tok.last_used_at < now - USE_AUDIT_INTERVAL:
                audit.record("token_used", request=request, user=acting, method="agent_token",
                             token=f"{PREFIX}{tok.prefix}", name=tok.name, actor=actor, owner=user.username)
            AccessToken.objects.filter(pk=tok.pk).update(last_used_at=now, last_used_ip=ip or None)
        bind(request, raw, acting=acting, owner=user, rel=rel, actor=actor, via_agent=False,
             kind="agent_token", token_label=f"{PREFIX}{tok.prefix}", actors=tok.actors,
             scopes=[s for s in AccessToken.SCOPES if s in (tok.scopes or [])])
        return acting, tok

    @staticmethod
    def _check_projects(raw, allowed):
        allowed = {int(p) for p in allowed}
        candidates = [raw.GET.get("project"), raw.GET.get("project_id")]
        if raw.method.upper() not in READ_METHODS and raw.META.get("CONTENT_TYPE", "").startswith("application/json"):
            try:
                data = json.loads(raw.body or b"{}")
                if isinstance(data, dict):
                    candidates.append(data.get("project"))
            except ValueError:
                pass
        for c in candidates:
            if c in (None, ""):
                continue
            try:
                if int(c) not in allowed:
                    raise exc.PermissionDenied(_("Project not allowed for this token."))
            except (TypeError, ValueError):
                raise exc.PermissionDenied(_("Project not allowed for this token."))
