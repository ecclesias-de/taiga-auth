"""Endpoints under /api/v1/auth-ext/oidc/."""
import secrets
from datetime import timedelta
from urllib.parse import quote, urlencode

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import HttpResponseRedirect
from django.utils import timezone

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView
from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.models import IdentityProvider, UserAuthPolicy
from taiga_contrib_authcore.policy import PolicyDenied, assert_can_issue

from . import provider
from .flows import resolve_user
from .models import OidcLoginState, OidcOneTimeCode, sha256

COOKIE = "taiga_auth_oidc"
COOKIE_PATH = "/api/v1/"


def front_url(path="/login"):
    site = settings.SITES["front"]
    return f"{site['scheme']}://{site['domain']}{path}"


def api_url(path):
    site = settings.SITES["api"]
    return f"{site['scheme']}://{site['domain']}/api/v1/{path}"


def redirect_uri(idp):
    return api_url(f"auth-ext/oidc/{idp.slug}/callback")


def safe_next(value):
    if isinstance(value, str) and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value[:500]
    return ""


def _login_redirect(next_url="", fragment=""):
    url = front_url("/login")
    if next_url:
        url += "?" + urlencode({"next": next_url})
    return HttpResponseRedirect(url + "#" + fragment)


class Discover(APIView):
    """{email} -> {idp, label} or {local: true}. Unknown and local accounts get the same answer."""
    def post(self, request, *args, **kwargs):
        email = request.DATA.get("email")
        if not isinstance(email, str) or "@" not in email:
            raise exc.WrongArguments("email required")
        email = email.strip().lower()
        idp = None
        user = get_user_model().objects.filter(email__iexact=email).select_related("auth_policy__idp").first()
        pol = getattr(user, "auth_policy", None) if user else None
        if pol is not None:
            if pol.mode == UserAuthPolicy.MODE_IDP and pol.idp.enabled:
                idp = pol.idp
        else:
            idp = next((i for i in IdentityProvider.objects.filter(enabled=True) if i.matches_email_domain(email)),
                       None)
        if idp is None:
            return response.Ok({"local": True})
        return response.Ok({"idp": idp.slug, "label": idp.label, "logo_url": idp.logo_url})


class Start(APIView):
    """Browser redirect to the IdP (Authorization Code + PKCE S256, state, nonce)."""
    def get(self, request, slug=None, *args, **kwargs):
        idp = IdentityProvider.objects.filter(slug=slug, enabled=True).first()
        if idp is None:
            raise exc.NotFound()
        state, nonce, verifier, binding = (secrets.token_urlsafe(32), secrets.token_urlsafe(32),
                                           secrets.token_urlsafe(48), secrets.token_urlsafe(32))
        inv = request.QUERY_PARAMS.get("invitation_token", "") or ""
        OidcLoginState.objects.create(
            state_hash=sha256(state), idp=idp, nonce=nonce, code_verifier=verifier,
            binding_hash=sha256(binding), next_url=safe_next(request.QUERY_PARAMS.get("next")),
            invitation_token=inv[:60], reauth=request.QUERY_PARAMS.get("reauth") == "1")
        try:
            url = provider.authorization_url(idp, redirect_uri(idp), state, nonce, verifier,
                                             reauth=request.QUERY_PARAMS.get("reauth") == "1")
        except Exception as e:  # noqa: BLE001
            audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason="discovery",
                         detail=str(e)[:300])
            return _login_redirect(fragment="oidc_error=idp_error")
        resp = HttpResponseRedirect(url)
        resp.set_cookie(COOKIE, binding, max_age=conf.get("OIDC_STATE_SECONDS"), path=COOKIE_PATH,
                        httponly=True, samesite="Lax", secure=settings.SITES["api"]["scheme"] == "https")
        return resp


class Callback(APIView):
    def get(self, request, slug=None, *args, **kwargs):
        q = request.QUERY_PARAMS
        idp = IdentityProvider.objects.filter(slug=slug, enabled=True).first()
        state_val = q.get("state") or ""
        if idp is None or not state_val:
            return _login_redirect(fragment="oidc_error=expired")
        with transaction.atomic():
            st = (OidcLoginState.objects.select_for_update()
                  .filter(state_hash=sha256(state_val), idp=idp).first())
            max_age = timedelta(seconds=conf.get("OIDC_STATE_SECONDS"))
            if st is None or st.used_at is not None or st.created_at < timezone.now() - max_age:
                audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason="state_invalid")
                return _login_redirect(fragment="oidc_error=expired")
            st.used_at = timezone.now()  # single use (replay)
            st.save(update_fields=["used_at"])
        next_url = st.next_url
        binding = request.COOKIES.get(COOKIE, "")
        if not binding or sha256(binding) != st.binding_hash:
            audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason="binding_mismatch")
            return _login_redirect(next_url, "oidc_error=expired")
        if q.get("error"):
            audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason="idp_error",
                         detail=str(q.get("error"))[:100])
            return _login_redirect(next_url, "oidc_error=idp_error")
        try:
            token = provider.exchange_code(idp, redirect_uri(idp), q.get("code") or "", st.code_verifier)
            if "id_token" not in token:
                raise provider.OidcError("idp_error", "no id_token")
            claims = provider.validate_id_token(idp, token["id_token"], st.nonce)
            mfa = provider.check_mfa(idp, claims)
            if not claims.get("email"):  # e.g. Tine: email only via userinfo
                info = provider.userinfo(idp, token.get("access_token", ""), claims["sub"])
                claims = {**{k: v for k, v in info.items() if k != "sub"}, **claims}
            user, how = resolve_user(idp, claims, st.invitation_token)
            assert_can_issue(user, "idp", request, idp=idp)
        except provider.OidcError as e:
            audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason=e.code,
                         detail=e.detail[:300])
            return _login_redirect(next_url, f"oidc_error={e.code}")
        except PolicyDenied as e:
            audit.record("oidc_failed", request=request, success=False, idp=idp.slug, reason="policy:" + e.reason)
            return _login_redirect(next_url, "oidc_error=denied")
        code = secrets.token_urlsafe(32)
        # auth_time from the IdP (Tine sends it). Without the claim: time of this login.
        auth_time = int(claims.get("auth_time") or timezone.now().timestamp())
        OidcOneTimeCode.objects.create(
            code_hash=sha256(code), state=st, user=user, idp=idp, auth_time=auth_time,
            expires_at=timezone.now() + timedelta(seconds=conf.get("OIDC_CODE_SECONDS")))
        audit.record("oidc_callback_ok", request=request, user=user, idp=idp.slug, how=how, mfa=mfa,
                     sub=str(claims["sub"]))
        return _login_redirect(next_url, "oidc_code=" + quote(code))
