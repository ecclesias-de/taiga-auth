"""ExchangedTokenAuthentication (mode B): access tokens issued by an IdP, typically via RFC 8693
token exchange at the agent gateway.

    Authorization: Bearer <JWT from an IdP in TAIGA_AUTH_EXCHANGE_IDPS>

- signature/iss/exp via the IdP's JWKS (oidcmulti), `aud` must contain TAIGA_AUTH_EXCHANGE_AUDIENCE
- `sub` -> the human via ExternalIdentity(idp, sub) (same assignment as the SSO login)
- `scope` must contain EXCHANGE_SCOPE_READ; writes need EXCHANGE_SCOPE_WRITE
- `act` present (an agent acts): only from AGENT_NETWORKS; `act.sub` -> the human's twin with this
  act_id (created automatically if EXCHANGE_AUTO_CREATE_TWINS). X-Taiga-Actor: agent (default)
  acts as the twin, human acts as the human and marks the records "via agent".
- no `act`: the human, like a tgat token (TOKEN_NETWORKS)
Tokens of other issuers (Taiga's own JWTs have none) are left to the next class.
"""
import base64
import json

from django.apps import apps
from django.utils.translation import gettext_lazy as _

from taiga.base import exceptions as exc
from taiga.base.api.authentication import BaseAuthentication

READ_METHODS = ("GET", "HEAD", "OPTIONS")


class ExchangedAuth:
    """request.auth for exchanged tokens."""

    def __init__(self, idp, claims):
        self.idp = idp
        self.claims = claims
        self.payload = {}  # not a Taiga JWT: no tam/auth_time

    def __str__(self):
        return f"exchanged:{self.idp.slug}"


def _unverified_iss(token):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return None
    return payload.get("iss") if isinstance(payload, dict) else None


class ExchangedTokenAuthentication(BaseAuthentication):
    www_authenticate_realm = "api"

    def authenticate_header(self, request):
        return 'Bearer realm="api"'

    def authenticate(self, request):
        from taiga_contrib_authcore import audit, conf
        from taiga_contrib_authcore.models import ExternalIdentity, IdentityProvider, UserAuthPolicy
        from taiga_contrib_authcore.policy import get_policy
        from . import agents
        from .actor import AGENT, HUMAN, bind, check_networks, not_allowed, requested_actor, twin_usable
        from .rules import is_allowed

        slugs = conf.get("EXCHANGE_IDPS") or []
        if not slugs or not apps.is_installed("taiga_contrib_oidcmulti"):
            return None
        raw = getattr(request, "_request", request)
        header = raw.META.get("HTTP_AUTHORIZATION", "")
        if isinstance(header, bytes):
            header = header.decode("latin-1")
        parts = header.split()
        if len(parts) != 2 or parts[0] != "Bearer":
            return None
        token = parts[1]
        iss = _unverified_iss(token)
        if not iss:
            return None
        idp = IdentityProvider.objects.filter(slug__in=slugs, issuer=iss, enabled=True).first()
        if idp is None:
            return None

        from taiga_contrib_oidcmulti.provider import OidcError, validate_access_token
        try:
            claims = validate_access_token(idp, token, conf.get("EXCHANGE_AUDIENCE"))
        except OidcError as e:
            audit.record("token_denied", request=request, success=False, method="exchange", idp=idp.slug,
                         reason=e.code, detail=e.detail[:200])
            raise exc.AuthenticationFailed(_("Invalid token."))

        ident = ExternalIdentity.objects.select_related("user").filter(idp=idp, sub=claims["sub"]).first()
        owner = ident.user if ident else None
        pol = get_policy(owner) if owner else None
        if owner is None or not owner.is_active or pol is None or pol.mode != UserAuthPolicy.MODE_IDP \
                or pol.idp_id != idp.id:
            audit.record("token_denied", request=request, user=owner, success=False, method="exchange",
                         idp=idp.slug, reason="no_account")
            raise exc.AuthenticationFailed(_("Invalid token."))

        scopes = str(claims.get("scope") or "").split()
        method = raw.method.upper()
        if conf.get("EXCHANGE_SCOPE_READ") not in scopes and conf.get("EXCHANGE_SCOPE_WRITE") not in scopes:
            raise exc.PermissionDenied(_("Token has no Taiga scope."))
        if method not in READ_METHODS and conf.get("EXCHANGE_SCOPE_WRITE") not in scopes:
            raise exc.PermissionDenied(_("Token scope 'read' does not allow this method."))
        if not is_allowed(raw.path, method, None):
            raise exc.PermissionDenied(_("Path not allowed for access tokens."))

        act = claims.get("act")
        rel, acting, via = None, owner, False
        if isinstance(act, dict) and act.get("sub"):
            if not agents.enabled():
                raise exc.AuthenticationFailed(_("Agent not available."))
            check_networks(request, owner, True, "exchange")
            actor = requested_actor(raw, AGENT)
            rel = agents.twin_for_act(owner, act["sub"], request=request)
            if not twin_usable(rel):
                audit.record("token_denied", request=request, user=owner, success=False, method="exchange",
                             idp=idp.slug, reason="no_twin", act=str(act["sub"])[:100])
                raise exc.PermissionDenied(_("No agent account for this agent."))
            if actor == AGENT:
                acting = rel.twin
            else:
                via = True
        else:
            actor = requested_actor(raw, HUMAN)
            if actor == AGENT:
                raise not_allowed(actor)
            check_networks(request, owner, False, "exchange")
        # with act: the twin, or the human "via agent" (both only from AGENT_NETWORKS); without: the human
        actors = [AGENT, HUMAN] if rel is not None else [HUMAN]
        token_scopes = (["read"] if conf.get("EXCHANGE_SCOPE_READ") in scopes or conf.get("EXCHANGE_SCOPE_WRITE") in scopes
                        else []) + (["write"] if conf.get("EXCHANGE_SCOPE_WRITE") in scopes else [])
        bind(request, raw, acting=acting, owner=owner, rel=rel, actor=actor, via_agent=via, kind="exchange",
             token_label=f"exchange:{idp.slug}:{str(claims.get('jti') or '')[:40]}", actors=actors,
             scopes=token_scopes)
        return acting, ExchangedAuth(idp, claims)
