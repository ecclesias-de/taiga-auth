"""OIDC client logic per IdentityProvider: discovery, JWKS (cache + key rotation), code exchange,
ID token validation, MFA check, userinfo."""
import time

import requests
from authlib.integrations.requests_client import OAuth2Session
from django.core.cache import cache
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from joserfc.jws import JWSRegistry
from joserfc.registry import HeaderParameter

from taiga_contrib_authcore import conf
from taiga_contrib_authcore.models import IdentityProvider

HTTP_TIMEOUT = 10
META_TTL = 3600
JWKS_TTL = 3600
JWKS_MIN_REFRESH = 60  # forced reload on an unknown kid at most every 60 s
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"]
# Tine writes a non-standard "sub" into the JWS header (SSO/Facade/OpenIdConnect/IdToken.php).
# Allow exactly that one, keep the strict header check otherwise.
JWS_REGISTRY = JWSRegistry(header_registry={"sub": HeaderParameter("Subject (Tine, non-standard)", "str")},
                           algorithms=ALGORITHMS)


class OidcError(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _get_json(url):
    if not (url.startswith("https://") or conf.get("LAB")):
        raise OidcError("idp_error", f"non-https URL not allowed: {url}")
    r = requests.get(url, timeout=HTTP_TIMEOUT, headers={"Accept": "application/json"})
    r.raise_for_status()
    return r.json()


def metadata(idp: IdentityProvider):
    key = f"taiga-auth:oidc-meta:{idp.pk}:{idp.issuer}"
    meta = cache.get(key)
    if meta is None:
        meta = _get_json(idp.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if meta.get("issuer") != idp.issuer:
            raise OidcError("idp_error", f"issuer mismatch: {meta.get('issuer')!r} != {idp.issuer!r}")
        cache.set(key, meta, META_TTL)
    return meta


def jwks(idp: IdentityProvider, force=False):
    key = f"taiga-auth:oidc-jwks:{idp.pk}"
    data = None if force else cache.get(key)
    if data is None:
        data = _get_json(metadata(idp)["jwks_uri"])
        cache.set(key, data, JWKS_TTL)
        cache.set(key + ":ts", time.time(), JWKS_TTL)
    return KeySet.import_key_set(data)


def _keyset_for(idp, kid):
    ks = jwks(idp)
    if kid and not any(k.kid == kid for k in ks.keys):
        last = cache.get(f"taiga-auth:oidc-jwks:{idp.pk}:ts") or 0
        if time.time() - last > JWKS_MIN_REFRESH:
            ks = jwks(idp, force=True)  # key rotation at the IdP
    return ks


def session(idp, redirect_uri):
    return OAuth2Session(idp.client_id, idp.client_secret, scope=idp.scopes, redirect_uri=redirect_uri,
                         code_challenge_method="S256", token_endpoint_auth_method="client_secret_basic")


def authorization_url(idp, redirect_uri, state, nonce, code_verifier, reauth=False):
    extra = {"max_age": 0, "prompt": "login"} if reauth else {}
    url, _ = session(idp, redirect_uri).create_authorization_url(
        metadata(idp)["authorization_endpoint"], state=state, nonce=nonce, code_verifier=code_verifier, **extra)
    return url


def exchange_code(idp, redirect_uri, code, code_verifier):
    try:
        return session(idp, redirect_uri).fetch_token(
            metadata(idp)["token_endpoint"], code=code, code_verifier=code_verifier, timeout=HTTP_TIMEOUT)
    except Exception as e:  # noqa: BLE001 – authlib/requests errors -> uniform error
        raise OidcError("idp_error", f"token exchange failed: {e}")


def validate_id_token(idp, id_token, nonce):
    """Signature (JWKS), iss (exact), aud/azp, exp/iat (leeway ≤ 60 s), nonce."""
    try:
        header = jwt.decode(id_token, lambda obj: _keyset_for(idp, obj.headers().get("kid")),
                            algorithms=ALGORITHMS, registry=JWS_REGISTRY)
    except JoseError as e:
        raise OidcError("idp_error", f"id_token signature invalid: {e}")
    claims = header.claims
    leeway = min(int(conf.get("OIDC_LEEWAY_SECONDS")), 60)
    try:
        jwt.JWTClaimsRegistry(
            leeway=leeway,
            iss={"essential": True, "value": idp.issuer},
            sub={"essential": True},
            exp={"essential": True},
            iat={"essential": True},
            nonce={"essential": True, "value": nonce},
        ).validate(claims)
    except JoseError as e:
        raise OidcError("idp_error", f"id_token claims invalid: {e}")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if idp.client_id not in auds:
        raise OidcError("idp_error", "aud mismatch")
    if len(auds) > 1 and claims.get("azp") != idp.client_id:
        raise OidcError("idp_error", "azp mismatch")
    return claims


def validate_access_token(idp, token, audience):
    """Access token issued by the IdP (RFC 9068 JWT, e.g. from RFC 8693 token exchange):
    signature (JWKS), iss (exact), sub, exp (leeway ≤ 60 s), aud contains `audience`."""
    try:
        decoded = jwt.decode(token, lambda obj: _keyset_for(idp, obj.headers().get("kid")),
                             algorithms=ALGORITHMS, registry=JWS_REGISTRY)
    except JoseError as e:
        raise OidcError("invalid_token", f"signature invalid: {e}")
    claims = decoded.claims
    leeway = min(int(conf.get("OIDC_LEEWAY_SECONDS")), 60)
    try:
        jwt.JWTClaimsRegistry(
            leeway=leeway,
            iss={"essential": True, "value": idp.issuer},
            sub={"essential": True},
            exp={"essential": True},
        ).validate(claims)
    except JoseError as e:
        raise OidcError("invalid_token", f"claims invalid: {e}")
    aud = claims.get("aud")
    if not audience or audience not in (aud if isinstance(aud, list) else [aud]):
        raise OidcError("invalid_token", "aud mismatch")
    return claims


def check_mfa(idp, claims):
    """require_claim: amr contains a value from mfa_amr_any OR acr in mfa_acr_values."""
    if idp.mfa_policy == IdentityProvider.MFA_TRUST_CONTRACT:
        return "trust_contract"
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    if set(amr) & set(idp.mfa_amr_any or []):
        return "amr:" + ",".join(sorted(set(amr) & set(idp.mfa_amr_any)))
    if claims.get("acr") and claims.get("acr") in (idp.mfa_acr_values or []):
        return "acr:" + claims["acr"]
    raise OidcError("mfa_missing", f"amr={amr!r} acr={claims.get('acr')!r}")


def userinfo(idp, access_token, sub):
    url = metadata(idp).get("userinfo_endpoint")
    if not url:
        return {}
    r = requests.get(url, headers={"Authorization": f"Bearer {access_token}"}, timeout=HTTP_TIMEOUT)
    if r.status_code != 200:
        return {}
    data = r.json()
    if data.get("sub") != sub:  # OIDC Core 5.3.2
        raise OidcError("idp_error", "userinfo sub mismatch")
    return data
