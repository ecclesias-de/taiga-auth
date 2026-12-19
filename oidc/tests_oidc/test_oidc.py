import json
import time
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

from tests import factories as f
from taiga.auth.tokens import RefreshToken
from taiga_contrib_authcore.models import AuthEvent, ExternalIdentity, IdentityProvider
from taiga_contrib_authcore.policy import set_policy
from taiga_contrib_oidcmulti import provider
from taiga_contrib_oidcmulti.models import OidcLoginState

pytestmark = pytest.mark.django_db
ISS = "https://idp.example"


class FakeIdP:
    def __init__(self):
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "alg": "RS256", "use": "sig"})
        self.claims = {}
        self.userinfo = None
        self.jwks_fetches = 0

    def sign(self, claims, key=None):
        key = key or self.key
        return jwt.encode({"alg": "RS256", "kid": key.kid}, claims, key)

    def get_json(self, url):
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": ISS, "authorization_endpoint": ISS + "/auth", "token_endpoint": ISS + "/token",
                    "jwks_uri": ISS + "/jwks", "userinfo_endpoint": ISS + "/userinfo"}
        if url.endswith("/jwks"):
            self.jwks_fetches += 1
            return KeySet([self.key]).as_dict(private=False)
        raise AssertionError(url)

    def exchange(self, idp, redirect_uri, code, verifier):
        now = int(time.time())
        base = {"iss": ISS, "aud": idp.client_id, "sub": "sub-alice", "iat": now, "exp": now + 300,
                "auth_time": now - 5, "nonce": self.nonce, "email": "alice@intern.test", "email_verified": True,
                "amr": ["pwd", "otp"]}
        base.update(self.claims)
        base = {k: v for k, v in base.items() if v is not None}
        return {"access_token": "at", "id_token": self.sign(base)}


@pytest.fixture
def fake(settings):
    from django.core.cache import cache
    cache.clear()
    idp_fake = FakeIdP()
    with mock.patch.object(provider, "_get_json", side_effect=idp_fake.get_json), \
         mock.patch.object(provider, "exchange_code", side_effect=idp_fake.exchange), \
         mock.patch.object(provider, "userinfo", side_effect=lambda idp, at, sub: idp_fake.userinfo or {}):
        yield idp_fake


@pytest.fixture
def idp():
    i = IdentityProvider(slug="tine-a", label="Tine A", issuer=ISS, client_id="taiga",
                         email_domains=["intern.test"], mfa_policy="require_claim", mfa_amr_any=["otp", "mfa"])
    i.client_secret = "s"
    i.save()
    return i


def start(client, idp, fake, **params):
    r = client.get(f"/api/v1/auth-ext/oidc/{idp.slug}/start", params)
    assert r.status_code == 302, r.content
    q = parse_qs(urlparse(r["Location"]).query)
    fake.nonce = q["nonce"][0]
    return q


def callback(client, idp, q, **extra):
    r = client.get(f"/api/v1/auth-ext/oidc/{idp.slug}/callback", {"code": "c", "state": q["state"][0]}, **extra)
    assert r.status_code == 302
    frag = urlparse(r["Location"]).fragment
    return dict(p.split("=", 1) for p in frag.split("&")) if frag else {}


def exchange(client, code):
    return client.json.post("/api/v1/auth", json.dumps({"type": "oidc", "code": code}))


def alice_linked(idp):
    alice = f.UserFactory(username="alice", email="alice@intern.test")
    set_policy(alice, "idp", idp)
    ExternalIdentity.objects.create(idp=idp, sub="sub-alice", user=alice)
    return alice


# --- discover ------------------------------------------------------------------
def test_discover(client, idp):
    post = lambda e: client.json.post("/api/v1/auth-ext/core/discover", json.dumps({"email": e})).json()
    assert post("x@intern.test")["method"] == "idp" and post("x@intern.test")["idp"] == "tine-a"
    local = f.UserFactory(email="carla@freelancer.test")
    set_policy(local, "local_mfa")
    assert post("carla@freelancer.test") == post("unknown@freelancer.test") == {"method": "password"}
    # a local account inside an IdP domain stays local (explicit policy wins over the domain)
    inside = f.UserFactory(email="legacy@intern.test")
    set_policy(inside, "local_mfa")
    assert post("legacy@intern.test") == {"method": "password"}
    # pre-assigned user with a foreign domain
    ext = f.UserFactory(email="ext@gmail.test")
    set_policy(ext, "idp", idp)
    assert post("ext@gmail.test")["idp"] == "tine-a"
    # disabled IdP: falls through to password
    idp.enabled = False
    idp.save()
    assert post("x@intern.test") == {"method": "password"}


def test_start_uses_pkce_state_nonce_and_cookie(client, idp, fake):
    q = start(client, idp, fake, next="/project/lab")
    assert q["code_challenge_method"] == ["S256"] and q["code_challenge"] and q["nonce"] and q["state"]
    assert "taiga_auth_oidc" in client.cookies
    st = OidcLoginState.objects.get()
    assert st.state_hash != q["state"][0] and st.next_url == "/project/lab"
    start(client, idp, fake, next="//evil.example")
    assert OidcLoginState.objects.order_by("-id").first().next_url == ""


# --- happy path + #11 replay -----------------------------------------------------
def test_login_existing_identity_and_replay(client, idp, fake):
    alice = alice_linked(idp)
    q = start(client, idp, fake)
    frag = callback(client, idp, q)
    assert "oidc_code" in frag, frag
    r = exchange(client, frag["oidc_code"])
    assert r.status_code == 200, r.content
    assert RefreshToken(r.json()["refresh"])["tam"] == "idp:tine-a"
    assert r.json()["id"] == alice.id
    assert exchange(client, frag["oidc_code"]).status_code == 400          # code replay
    assert callback(client, idp, q) == {"oidc_error": "expired"}          # callback replay


def test_code_bound_to_browser_cookie(client, idp, fake):
    alice_linked(idp)
    q = start(client, idp, fake)
    frag = callback(client, idp, q)
    client.cookies.pop("taiga_auth_oidc")
    assert exchange(client, frag["oidc_code"]).status_code == 400


def test_callback_without_binding_cookie_rejected(client, idp, fake):
    alice_linked(idp)
    q = start(client, idp, fake)
    client.cookies.pop("taiga_auth_oidc")
    assert callback(client, idp, q) == {"oidc_error": "expired"}


def test_code_expires(client, idp, fake, settings):
    alice_linked(idp)
    q = start(client, idp, fake)
    frag = callback(client, idp, q)
    from taiga_contrib_oidcmulti.models import OidcOneTimeCode
    from django.utils import timezone
    OidcOneTimeCode.objects.update(expires_at=timezone.now())
    assert exchange(client, frag["oidc_code"]).status_code == 400


# --- #8 MFA proof ------------------------------------------------------------------
@pytest.mark.parametrize("claims,ok", [
    ({"amr": None}, False), ({"amr": ["pwd"]}, False), ({"amr": ["pwd", "otp"]}, True),
    ({"amr": None, "acr": "urn:mfa"}, True), ({"amr": None, "acr": "urn:pwd"}, False)])
def test_mfa_required(client, idp, fake, claims, ok):
    idp.mfa_acr_values = ["urn:mfa"]
    idp.save()
    alice_linked(idp)
    fake.claims = claims
    frag = callback(client, idp, start(client, idp, fake))
    assert ("oidc_code" in frag) is ok, frag
    if not ok:
        assert frag == {"oidc_error": "mfa_missing"}
        assert AuthEvent.objects.filter(event="oidc_failed", data__reason="mfa_missing").exists()


def test_trust_contract_skips_mfa_check(client, idp, fake):
    idp.mfa_policy = "trust_contract"
    idp.save()
    alice_linked(idp)
    fake.claims = {"amr": None}
    assert "oidc_code" in callback(client, idp, start(client, idp, fake))


# --- token validation ---------------------------------------------------------------
@pytest.mark.parametrize("claims", [
    {"iss": "https://other.example"}, {"aud": "someone-else"}, {"aud": ["taiga", "x"]},  # azp missing
    {"exp": int(time.time()) - 120}, {"nonce": "wrong"}])
def test_invalid_id_token_rejected(client, idp, fake, claims):
    alice_linked(idp)
    q = start(client, idp, fake)
    fake.claims = claims
    assert callback(client, idp, q) == {"oidc_error": "idp_error"}


def test_wrong_signature_rejected(client, idp, fake):
    alice_linked(idp)
    q = start(client, idp, fake)
    other = RSAKey.generate_key(2048, parameters={"kid": "k1", "alg": "RS256"})
    orig = fake.exchange
    fake_tok = lambda *a: {**orig(*a), "id_token": fake.sign(jwt.decode(orig(*a)["id_token"],
                                                                         fake.key).claims, other)}
    with mock.patch.object(provider, "exchange_code", side_effect=fake_tok):
        assert callback(client, idp, q) == {"oidc_error": "idp_error"}


def test_key_rotation_refetches_jwks(client, idp, fake):
    alice_linked(idp)
    callback(client, idp, start(client, idp, fake))
    n = fake.jwks_fetches
    fake.key = RSAKey.generate_key(2048, parameters={"kid": "k2", "alg": "RS256", "use": "sig"})
    from django.core.cache import cache
    cache.delete(f"taiga-auth:oidc-jwks:{idp.pk}:ts")
    assert "oidc_code" in callback(client, idp, start(client, idp, fake))
    assert fake.jwks_fetches == n + 1


# --- #9 / #10: email and account takeover ------------------------------------------
@pytest.mark.parametrize("claims", [{"email_verified": False}, {"email": "x@other.test"},
                                    {"email_verified": None}])
def test_unverified_or_foreign_email_rejected(client, idp, fake, claims):
    idp.allow_auto_provision = True
    idp.save()
    fake.claims = {"sub": "new-sub", **claims}
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "email_unverified"}
    assert not ExternalIdentity.objects.filter(sub="new-sub").exists()


def test_email_trusted_allows_missing_email_verified_but_not_false(client, idp, fake):
    idp.allow_auto_provision = True
    idp.email_trusted = True
    idp.save()
    fake.claims = {"sub": "s-1", "email": "new1@intern.test", "email_verified": None}
    assert "oidc_code" in callback(client, idp, start(client, idp, fake))
    fake.claims = {"sub": "s-2", "email": "new2@intern.test", "email_verified": False}
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "email_unverified"}


def test_other_sub_with_alice_email_gets_no_access(client, idp, fake):
    alice = alice_linked(idp)
    idp.allow_auto_provision = True
    idp.save()
    fake.claims = {"sub": "attacker-sub"}  # same email as Alice, different sub
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "account_conflict"}
    assert not ExternalIdentity.objects.filter(sub="attacker-sub").exists()
    assert ExternalIdentity.objects.get(user=alice).sub == "sub-alice"


def test_local_account_never_taken_over_by_email(client, idp, fake):
    """A local account that is NOT assigned to the IdP (here: created after the IdP was saved,
    so the automatic assignment did not run) is never taken over via the email."""
    carla = f.UserFactory(email="carla@intern.test")
    set_policy(carla, "local_mfa")
    IdentityProvider.objects.filter(pk=idp.pk).update(allow_auto_provision=True)  # no save signal
    fake.claims = {"sub": "s-carla", "email": "carla@intern.test"}
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "account_conflict"}


def test_preassigned_account_is_linked(client, idp, fake):
    u = f.UserFactory(email="pre@intern.test")
    set_policy(u, "idp", idp)
    idp.allow_auto_provision = True
    idp.save()
    fake.claims = {"sub": "s-pre", "email": "pre@intern.test"}
    frag = callback(client, idp, start(client, idp, fake))
    assert exchange(client, frag["oidc_code"]).json()["id"] == u.id


def test_no_account_without_invitation_or_auto_provision(client, idp, fake):
    fake.claims = {"sub": "s-x", "email": "x@intern.test"}
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "no_account"}


# --- #2 (unit): invitation via IdP ------------------------------------------------------
def test_invitation_creates_idp_account_and_accepts(client, idp, fake):
    m = f.MembershipFactory(user=None, email="bob@intern.test")
    q = start(client, idp, fake, invitation_token=m.token, next="/project/x")
    fake.claims = {"sub": "sub-bob", "email": "bob@intern.test", "email_verified": None, "name": "Bob B"}
    idp.email_trusted = True
    idp.save()
    frag = callback(client, idp, q)
    assert "oidc_code" in frag
    m.refresh_from_db()
    assert m.user.email == "bob@intern.test" and m.user.auth_policy.mode == "idp" and m.token is None
    assert m.user.auth_policy.idp == idp and not m.user.has_usable_password()
    assert ExternalIdentity.objects.get(idp=idp, sub="sub-bob").user == m.user


def test_invitation_email_must_match(client, idp, fake):
    m = f.MembershipFactory(user=None, email="bob@intern.test")
    q = start(client, idp, fake, invitation_token=m.token)
    fake.claims = {"sub": "sub-x", "email": "eve@intern.test"}
    assert callback(client, idp, q) == {"oidc_error": "email_unverified"}
    m.refresh_from_db()
    assert m.user is None


def test_userinfo_used_when_email_missing(client, idp, fake):
    idp.allow_auto_provision = True
    idp.email_trusted = True
    idp.save()
    fake.claims = {"sub": "s-ui", "email": None, "email_verified": None}
    fake.userinfo = {"sub": "s-ui", "email": "ui@intern.test", "name": "U I"}
    frag = callback(client, idp, start(client, idp, fake))
    assert "oidc_code" in frag
    assert ExternalIdentity.objects.get(sub="s-ui").user.email == "ui@intern.test"


def test_disabled_idp_and_policy_mismatch(client, idp, fake):
    alice = alice_linked(idp)
    set_policy(alice, "local_mfa")  # admin moved Alice to local
    assert callback(client, idp, start(client, idp, fake)) == {"oidc_error": "denied"}


def test_tine_style_sub_header_accepted_other_unknown_headers_rejected(client, idp, fake):
    alice_linked(idp)
    q = start(client, idp, fake)
    orig = fake.exchange

    def with_header(extra):
        def f(*a):
            tok = orig(*a)
            claims = jwt.decode(tok["id_token"], fake.key).claims
            from joserfc.jws import JWSRegistry
            loose = JWSRegistry(strict_check_header=False)
            return {**tok, "id_token": jwt.encode({"alg": "RS256", "kid": "k1", **extra}, claims, fake.key,
                                                  registry=loose)}
        return f
    with mock.patch.object(provider, "exchange_code", side_effect=with_header({"sub": "sub-alice"})):
        assert "oidc_code" in callback(client, idp, q)
    q = start(client, idp, fake)
    with mock.patch.object(provider, "exchange_code", side_effect=with_header({"x-evil": "1"})):
        assert callback(client, idp, q) == {"oidc_error": "idp_error"}


# --- existing accounts in IdP domains, usernames ----------------------------------------
def test_saving_idp_assigns_existing_domain_accounts(client, idp, fake):
    """Existing accounts whose email belongs to the IdP sign in via SSO (pre-assigned, linked at
    the first login, keep their username). Breakglass/service and other domains stay."""
    carla = f.UserFactory(username="carla.local", email="carla@intern.test")
    set_policy(carla, "local_mfa")
    bg = f.UserFactory(email="bg@intern.test")
    set_policy(bg, "breakglass")
    other = f.UserFactory(email="o@else.test")
    set_policy(other, "local_mfa")
    idp.save()
    for u in (carla, bg, other):
        u.auth_policy.refresh_from_db()
    modes = {u.email: (u.auth_policy.mode, u.auth_policy.allow_local) for u in (carla, bg, other)}
    assert modes == {"carla@intern.test": ("idp", False), "bg@intern.test": ("breakglass", False),
                     "o@else.test": ("local_mfa", False)}
    fake.claims = {"sub": "s-carla", "email": "carla@intern.test", "preferred_username": "cweiss"}
    frag = callback(client, idp, start(client, idp, fake))
    data = exchange(client, frag["oidc_code"]).json()
    assert data["id"] == carla.id and data["username"] == "carla.local"  # username kept
    assert ExternalIdentity.objects.get(idp=idp, sub="s-carla").user == carla


def test_rollout_assigns_idp_by_domain(idp):
    from django.core.management import call_command
    a = f.UserFactory(email="a@intern.test")
    b = f.UserFactory(email="b@else.test")
    call_command("authcore_rollout")
    a.refresh_from_db(), b.refresh_from_db()
    assert (a.auth_policy.mode, a.auth_policy.idp) == ("idp", idp)
    assert b.auth_policy.mode == "local_mfa"


@pytest.mark.parametrize("prefix, claims, expected", [
    ("partner-", {"preferred_username": "jdoe"}, "partner-jdoe"),
    ("", {"preferred_username": "jdoe@intern.test"}, "jdoe"),
    ("partner-", {"preferred_username": None}, "partner-new"),  # fallback: local part of the email
])
def test_new_account_username(client, idp, fake, prefix, claims, expected):
    idp.username_prefix = prefix
    idp.allow_auto_provision = True
    idp.save()
    fake.claims = {"sub": "s-new", "email": "new@intern.test", **claims}
    frag = callback(client, idp, start(client, idp, fake))
    assert exchange(client, frag["oidc_code"]).json()["username"] == expected


def test_username_prefix_collision_gets_suffix(client, idp, fake):
    f.UserFactory(username="partner-jdoe", email="x@else.test")
    idp.username_prefix = "partner-"
    idp.allow_auto_provision = True
    idp.save()
    fake.claims = {"sub": "s-j", "email": "jdoe@intern.test", "preferred_username": "jdoe"}
    frag = callback(client, idp, start(client, idp, fake))
    name = exchange(client, frag["oidc_code"]).json()["username"]
    assert name.startswith("partner-jdoe-") and len(name) == len("partner-jdoe-") + 4
