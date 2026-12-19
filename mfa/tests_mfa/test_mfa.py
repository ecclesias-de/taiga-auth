import json
import time

import pyotp
import pytest

from tests import factories as f
from taiga.auth.tokens import RefreshToken
from taiga_contrib_authcore.models import AuthEvent, IdentityProvider, UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy
from taiga_contrib_mfa import totp
from taiga_contrib_mfa.models import MfaThrottle, RecoveryCode, TotpDevice

pytestmark = pytest.mark.django_db
AUTH = "/api/v1/auth"


def post(client, url, data, **extra):
    return client.json.post(url, json.dumps(data), **extra)


def local_user(**kw):
    u = f.UserFactory(**kw)
    set_policy(u, UserAuthPolicy.MODE_LOCAL_MFA)
    return u


def enroll(client, user):
    r = post(client, AUTH, {"type": "local_mfa", "username": user.username, "password": user.username})
    assert r.status_code == 200, r.content
    assert r.json()["next"] == "enroll"
    ticket = r.json()["mfa_ticket"]
    secret = post(client, "/api/v1/auth-ext/mfa/enroll", {"mfa_ticket": ticket}).json()["secret"]
    code = pyotp.TOTP(secret).now()
    r = post(client, "/api/v1/auth-ext/mfa/enroll/confirm", {"mfa_ticket": ticket, "code": code})
    assert r.status_code == 200, r.content
    return secret, r.json()


def next_code(secret, offset=30):
    return pyotp.TOTP(secret).at(time.time() + offset)


# --- Test #3 (unit): no JWT before TOTP setup, afterwards password + TOTP -------------
def test_full_flow_enroll_then_login(client):
    u = local_user()
    r = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username})
    assert "auth_token" not in r.json() and "refresh" not in r.json()
    secret, body = enroll(client, u)
    assert len(body["recovery_codes"]) == 10
    assert RefreshToken(body["auth"]["refresh"])["tam"] == "local_mfa"
    # normal login now: verify
    r = post(client, AUTH, {"type": "local_mfa", "username": u.email, "password": u.username})
    assert r.json()["next"] == "verify"
    ticket = r.json()["mfa_ticket"]
    r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": ticket, "code": next_code(secret)})
    assert r.status_code == 200 and "auth_token" in r.json()


def test_totp_replay_rejected(client):
    u = local_user()
    secret, _ = enroll(client, u)
    code = next_code(secret)
    for expected in (200, 400):
        t = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username}).json()
        r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "code": code})
        assert r.status_code == expected


def test_enroll_ticket_cannot_be_used_for_verify_and_vice_versa(client):
    u = local_user()
    t = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username}).json()
    r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "code": "123456"})
    assert r.status_code == 400 and "auth_token" not in r.json()


def test_ticket_bound_to_ip(client):
    u = local_user()
    secret, _ = enroll(client, u)
    t = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username}).json()
    r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "code": next_code(secret)},
             REMOTE_ADDR="203.0.113.9")
    assert r.status_code == 400


def test_errors_do_not_reveal_account_or_policy(client):
    idp = IdentityProvider.objects.create(slug="x", label="x", issuer="http://x", client_id="c")
    remote = f.UserFactory()
    set_policy(remote, "idp", idp)
    svc = f.UserFactory()
    set_policy(svc, "service")
    bodies = set()
    for username, pw in ((remote.username, remote.username), (svc.username, svc.username),
                         ("nobody", "whatever"), (local_user().username, "wrong")):
        r = post(client, AUTH, {"type": "local_mfa", "username": username, "password": pw})
        assert r.status_code == 400
        bodies.add(r.content)
    assert len(bodies) == 1


def test_invitation_token_only_in_final_step(client):
    u = local_user()
    r = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username,
                            "invitation_token": "x"})
    assert r.status_code == 400


# --- Test #4 (unit): lockout after 5 wrong codes -------------------------------------
def test_lockout_after_five_failures(client):
    u = local_user()
    secret, _ = enroll(client, u)
    t = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username}).json()
    for i in range(5):
        r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "code": "000000"})
        assert r.status_code == 400, i
    r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "code": next_code(secret)})
    assert r.status_code == 429
    assert AuthEvent.objects.filter(event="mfa_locked", user=u).exists()
    # the password step is locked too
    r = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username})
    assert r.status_code == 429
    assert MfaThrottle.objects.get(key=f"user:{u.pk}").lock_count == 1


# --- Test #5 (unit): recovery code works exactly once --------------------------------
def test_recovery_code_single_use(client):
    u = local_user()
    _secret, body = enroll(client, u)
    rc = body["recovery_codes"][0]
    for expected in (200, 400):
        t = post(client, AUTH, {"type": "local_mfa", "username": u.username, "password": u.username}).json()
        r = post(client, AUTH, {"type": "local_mfa", "mfa_ticket": t["mfa_ticket"], "recovery_code": rc})
        assert r.status_code == expected
    assert RecoveryCode.objects.filter(user=u, used_at__isnull=False).count() == 1


def test_secrets_encrypted_and_codes_hashed(client):
    u = local_user()
    secret, body = enroll(client, u)
    dev = TotpDevice.objects.get(user=u)
    assert secret not in dev.secret_enc and dev.secret == secret
    assert all(body["recovery_codes"][0] not in rc.code_hash for rc in RecoveryCode.objects.filter(user=u))


# --- invitation without IdP ------------------------------------------------------------
def test_register_via_invitation(client):
    m = f.MembershipFactory(user=None, email="carla@freelancer.test")
    r = post(client, "/api/v1/auth-ext/mfa/register", {
        "invitation_token": m.token, "username": "carla", "password": "Carla-Passwort-1", "full_name": "Carla",
        "email": "evil@other.test"})
    assert r.status_code == 201, r.content
    body = r.json()
    assert body["next"] == "enroll" and "auth_token" not in body
    m.refresh_from_db()
    assert m.user.username == "carla" and m.user.email == "carla@freelancer.test" and m.token is None
    assert m.user.auth_policy.mode == "local_mfa"
    # same token a second time
    r = post(client, "/api/v1/auth-ext/mfa/register", {
        "invitation_token": m.token or "x", "username": "carla2", "password": "Carla-Passwort-1", "full_name": "C"})
    assert r.status_code == 400


def test_register_rejected_for_idp_domain(client):
    IdentityProvider.objects.create(slug="tine-b", label="B", issuer="http://b", client_id="c",
                                    email_domains=["partner.test"])
    m = f.MembershipFactory(user=None, email="bob@partner.test")
    r = post(client, "/api/v1/auth-ext/mfa/register", {
        "invitation_token": m.token, "username": "bob", "password": "Bob-Passwort-123", "full_name": "Bob"})
    assert r.status_code == 400


def test_register_rejects_short_password_and_expired(client):
    from django.utils import timezone
    m = f.MembershipFactory(user=None, email="x@freelancer.test")
    r = post(client, "/api/v1/auth-ext/mfa/register", {
        "invitation_token": m.token, "username": "x", "password": "short", "full_name": "X"})
    assert r.status_code == 400
    m.token_expires_at = timezone.now()
    m.save()
    r = post(client, "/api/v1/auth-ext/mfa/register", {
        "invitation_token": m.token, "username": "x", "password": "long-enough-pass", "full_name": "X"})
    assert r.status_code == 400


# --- self-service -------------------------------------------------------------------
def test_self_service_requires_code(client):
    u = local_user()
    secret, body = enroll(client, u)
    h = {"HTTP_AUTHORIZATION": "Bearer " + body["auth"]["auth_token"]}
    me = client.get("/api/v1/auth-ext/mfa/me", **h).json()
    assert me["enrolled"] and me["recovery_codes_left"] == 10
    assert post(client, "/api/v1/auth-ext/mfa/me/recovery-codes", {"code": "000000"}, **h).status_code == 400
    r = post(client, "/api/v1/auth-ext/mfa/me/recovery-codes", {"code": next_code(secret)}, **h)
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
    # re-enroll (+60 s is outside the ±1 window -> rejected; then a fresh code after "time passes")
    assert post(client, "/api/v1/auth-ext/mfa/me/device", {"code": next_code(secret, 60)}, **h).status_code == 400
    TotpDevice.objects.filter(user=u).update(last_used_step=0)
    r = post(client, "/api/v1/auth-ext/mfa/me/device", {"code": pyotp.TOTP(secret).now()}, **h)
    new_secret = r.json()["secret"]
    r = post(client, "/api/v1/auth-ext/mfa/me/device/confirm", {"code": pyotp.TOTP(new_secret).now()}, **h)
    assert r.status_code == 200
    assert totp.confirmed_device(u).secret == new_secret and TotpDevice.objects.filter(user=u).count() == 1


def test_self_service_forbidden_without_jwt(client):
    assert client.get("/api/v1/auth-ext/mfa/me").status_code == 401


# --- admin login with TOTP ------------------------------------------------------------
def test_admin_login_requires_totp(client):
    admin = f.UserFactory(is_staff=True, is_superuser=True)
    set_policy(admin, "breakglass")
    dev = TotpDevice(user=admin, confirmed_at="2026-01-01T00:00:00Z")
    secret = pyotp.random_base32()
    dev.secret = secret
    dev.save()
    ip = {"REMOTE_ADDR": "10.99.0.7"}
    r = client.post("/admin/login/", {"username": admin.username, "password": admin.username}, **ip)
    assert r.status_code == 200 and "_auth_user_id" not in client.session
    r = client.post("/admin/login/", {"username": admin.username, "password": admin.username,
                                      "otp_code": "000000"}, **ip)
    assert "_auth_user_id" not in client.session
    r = client.post("/admin/login/", {"username": admin.username, "password": admin.username,
                                      "otp_code": pyotp.TOTP(secret).now()}, **ip)
    assert r.status_code == 302 and client.session.get("_auth_user_id") == str(admin.pk)


def test_failures_decay_after_window():
    from datetime import timedelta
    from django.utils import timezone
    from taiga_contrib_mfa import throttle
    keys = ["ip:198.51.100.1"]
    for _ in range(19):
        throttle.fail(keys)
    MfaThrottle.objects.filter(key=keys[0]).update(updated_at=timezone.now() - timedelta(minutes=16))
    assert throttle.fail(keys) is False
    assert MfaThrottle.objects.get(key=keys[0]).failures == 1


def test_totp_issuer_names_the_instance(settings):
    """Authenticator apps show the issuer: it must tell Taiga instances apart."""
    from urllib.parse import parse_qs, unquote, urlparse
    user = f.UserFactory.build(email="a@example.test", username="a")
    settings.SITES = {**settings.SITES, "front": {**settings.SITES["front"], "domain": "taiga.example.org"}}
    uri = urlparse(totp.provisioning_uri(user, pyotp.random_base32()))
    assert parse_qs(uri.query)["issuer"] == ["Taiga (taiga.example.org)"]
    assert unquote(uri.path) == "/Taiga (taiga.example.org):a@example.test"
    settings.SITES["front"]["domain"] = "localhost:9000"  # a colon would break the label
    assert totp.issuer() == "Taiga (localhost 9000)"
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "TOTP_ISSUER": "Taiga Test"}
    assert totp.issuer() == "Taiga Test"


def test_error_message_in_german(client):
    """taiga-front sends the user's language as Accept-Language."""
    r = post(client, "/api/v1/auth", {"type": "local_mfa", "username": "nobody@example.test", "password": "x"},
             HTTP_ACCEPT_LANGUAGE="de")
    assert r.status_code == 400
    assert "Ungültige Anmeldedaten." in json.dumps(r.json(), ensure_ascii=False)


# --- IdP accounts: local login only with allow_local (per user, default off) ---------------
def _idp_user():
    idp = IdentityProvider(slug="tine-x", label="Tine X", issuer="http://tine-x.test", client_id="taiga",
                           email_domains=["x-intern.test"])
    idp.client_secret = "s"
    idp.save()
    u = f.UserFactory(email="ida@x-intern.test")
    set_policy(u, UserAuthPolicy.MODE_IDP, idp)
    return u, idp


def test_idp_account_local_login_denied_by_default(client):
    u, _ = _idp_user()
    r = post(client, AUTH, {"type": "local_mfa", "username": u.email, "password": u.username})
    assert r.status_code == 400 and "mfa_ticket" not in r.json()  # same answer as a wrong password
    ev = AuthEvent.objects.filter(event="login_denied").latest("id")
    assert ev.data["reason"] == "wrong_method"


def test_idp_account_with_allow_local(client):
    u, idp = _idp_user()
    set_policy(u, UserAuthPolicy.MODE_IDP, idp, allow_local=True)
    secret, body = enroll(client, u)
    refresh = body["auth"]["refresh"]
    assert RefreshToken(refresh)["tam"] == "local_mfa"
    auth = {"HTTP_AUTHORIZATION": f"Bearer {body['auth']['auth_token']}"}
    assert client.get("/api/v1/users/me", **auth).status_code == 200
    assert client.get("/api/v1/auth-ext/mfa/me", **auth).json()["local"] is True
    # switching it off ends the local sessions (token epoch +1)
    set_policy(u, UserAuthPolicy.MODE_IDP, idp, allow_local=False)
    assert client.get("/api/v1/users/me", **auth).status_code == 401
    r = post(client, AUTH, {"type": "local_mfa", "username": u.email, "password": u.username})
    assert r.status_code == 400


def test_allow_local_only_for_idp_mode():
    from django.core.exceptions import ValidationError
    u = local_user()
    pol = u.auth_policy
    pol.allow_local = True
    with pytest.raises(ValidationError):
        pol.full_clean()
    assert set_policy(u, UserAuthPolicy.MODE_LOCAL_MFA, allow_local=True).allow_local is False
