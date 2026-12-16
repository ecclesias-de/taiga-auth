import json

import pytest
from django.urls import reverse  # noqa: F401

from tests import factories as f
from taiga.auth.tokens import RefreshToken
from taiga_contrib_authcore.issue import issue_tokens
from taiga_contrib_authcore.models import AuthEvent, UserAuthPolicy
from taiga_contrib_authcore.policy import PolicyDenied, assert_can_issue, revoke_all_tokens, set_policy

from .helpers import make_idp, make_request, user_with_policy, link

pytestmark = pytest.mark.django_db

LOCAL = UserAuthPolicy.MODE_LOCAL_MFA


# --- Test #6: type=normal is blocked for every user -------------------------
@pytest.mark.parametrize("mode", ["local_mfa", "breakglass", "service", None])
def test_normal_login_forbidden(client, mode):
    user = f.UserFactory()
    if mode:
        set_policy(user, mode)
    resp = client.json.post("/api/v1/auth", json.dumps(
        {"type": "normal", "username": user.username, "password": user.username}))
    assert resp.status_code == 403
    assert "auth_token" not in resp.content.decode()
    assert AuthEvent.objects.filter(event="login_blocked", success=False).exists()


def test_normal_login_case_and_form_tricks(client):
    user = user_with_policy(LOCAL)
    for t in ("NORMAL", "Normal", "", "unknown"):
        r = client.json.post("/api/v1/auth", json.dumps({"type": t, "username": user.username,
                                                         "password": user.username}))
        assert r.status_code == 403, t
    # form-encoded: our parser could read something different from Taiga's -> refused
    r = client.post("/api/v1/auth", {"type": "normal", "username": user.username, "password": user.username})
    assert r.status_code == 400
    r = client.post("/api/v1/auth", "type=normal", content_type="text/plain")
    assert r.status_code == 400


# --- Test #7: register (public and private) ---------------------------------
@pytest.mark.parametrize("rtype", ["public", "private"])
def test_register_forbidden(client, rtype):
    membership = f.MembershipFactory(user=None, email="new@x.test")
    resp = client.json.post("/api/v1/auth/register", json.dumps({
        "type": rtype, "username": "newbie", "password": "Pa55word-long!", "full_name": "N",
        "email": "new@x.test", "token": membership.token, "accepted_terms": True}))
    assert resp.status_code == 403
    from django.contrib.auth import get_user_model
    assert not get_user_model().objects.filter(username="newbie").exists()


# --- Test #18: built-in app tokens are off ------------------------------------
def test_application_token_header_rejected(client):
    from taiga.external_apps.models import Application, ApplicationToken
    user = user_with_policy(LOCAL)
    app = Application.objects.create(id="app1", name="x", next_url="http://x")
    tok = ApplicationToken.objects.create(user=user, application=app, token="t" * 32)
    resp = client.get("/api/v1/users/me", HTTP_AUTHORIZATION=f"Application {tok.token}")
    assert resp.status_code == 401
    assert client.get("/api/v1/application-tokens").status_code == 404
    assert client.get("/api/v1/applications/app1").status_code == 404


# --- token issuing and claims ---------------------------------------------
def test_issue_requires_policy_and_matching_method():
    req = make_request()
    with pytest.raises(PolicyDenied):
        issue_tokens(f.UserFactory(), method="local_mfa", request=req)          # no policy
    with pytest.raises(PolicyDenied):
        issue_tokens(user_with_policy("service"), method="local_mfa", request=req)
    idp = make_idp()
    with pytest.raises(PolicyDenied):
        issue_tokens(user_with_policy("idp", idp), method="local_mfa", request=req)
    with pytest.raises(PolicyDenied):
        issue_tokens(user_with_policy(LOCAL), method="idp", idp=idp, request=req)
    data = issue_tokens(user_with_policy(LOCAL), method="local_mfa", request=req)
    claims = RefreshToken(data["refresh"]).payload
    assert claims["tam"] == "local_mfa" and claims["tep"] == 1 and claims["auth_time"] > 0


def test_idp_disabled_and_other_idp():
    a, b = make_idp("a"), make_idp("b")
    u = user_with_policy("idp", a)
    with pytest.raises(PolicyDenied):
        assert_can_issue(u, "idp", make_request(), idp=b)
    a.enabled = False
    a.save()
    with pytest.raises(PolicyDenied):
        assert_can_issue(u, "idp", make_request(), idp=a)


def test_breakglass_only_from_network():
    u = user_with_policy("breakglass")
    with pytest.raises(PolicyDenied):
        assert_can_issue(u, "local_mfa", make_request("192.0.2.1"))
    assert assert_can_issue(u, "local_mfa", make_request("10.99.1.2"))


# --- access tokens: PolicyJWTAuthentication --------------------------------
def _bearer(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


def test_access_token_requires_policy_claims(client):
    u = user_with_policy(LOCAL)
    good = issue_tokens(u, method="local_mfa", request=make_request())["auth_token"]
    assert client.get("/api/v1/users/me", **_bearer(good)).status_code == 200
    legacy = str(RefreshToken.for_user(u).access_token)  # like before the rollout: no tam/tep
    assert client.get("/api/v1/users/me", **_bearer(legacy)).status_code == 401
    revoke_all_tokens(u)
    assert client.get("/api/v1/users/me", **_bearer(good)).status_code == 401


def test_policy_change_invalidates_tokens(client):
    u = user_with_policy(LOCAL)
    data = issue_tokens(u, method="local_mfa", request=make_request())
    set_policy(u, "service")
    assert client.get("/api/v1/users/me", **_bearer(data["auth_token"])).status_code == 401
    r = client.json.post("/api/v1/auth/refresh", json.dumps({"refresh": data["refresh"]}))
    assert r.status_code == 401


def test_deactivation_invalidates_tokens(client):
    u = user_with_policy(LOCAL)
    data = issue_tokens(u, method="local_mfa", request=make_request())
    u.is_active = False
    u.save()
    u.is_active = True  # reactivation does not bring old tokens back (epoch changed)
    u.save()
    assert client.get("/api/v1/users/me", **_bearer(data["auth_token"])).status_code == 401


# --- refresh -------------------------------------------------------------
def test_refresh_ok_keeps_claims(client):
    u = user_with_policy(LOCAL)
    data = issue_tokens(u, method="local_mfa", request=make_request())
    r = client.json.post("/api/v1/auth/refresh", json.dumps({"refresh": data["refresh"]}))
    assert r.status_code == 200, r.content
    new = r.json()
    assert client.get("/api/v1/users/me", **_bearer(new["auth_token"])).status_code == 200
    assert RefreshToken(new["refresh"])["tam"] == "local_mfa"
    # old refresh token was denylisted by the rotation
    r2 = client.json.post("/api/v1/auth/refresh", json.dumps({"refresh": data["refresh"]}))
    assert r2.status_code == 401


def test_refresh_legacy_token_rejected(client):
    u = user_with_policy(LOCAL)
    legacy = str(RefreshToken.for_user(u))
    r = client.json.post("/api/v1/auth/refresh", json.dumps({"refresh": legacy}))
    assert r.status_code == 401
    assert AuthEvent.objects.filter(event="refresh_denied").exists()


def test_refresh_idp_unlinked(client):
    idp = make_idp()
    u = user_with_policy("idp", idp)
    ident = link(idp, u)
    data = issue_tokens(u, method="idp", idp=idp, request=make_request())
    ident.delete()
    r = client.json.post("/api/v1/auth/refresh", json.dumps({"refresh": data["refresh"]}))
    assert r.status_code == 401


# --- password recovery ------------------------------------------------------
def test_password_recovery_only_for_local(client, outbox):
    idp = make_idp()
    remote = user_with_policy("idp", idp)
    r = client.json.post("/api/v1/users/password_recovery", json.dumps({"username": remote.username}))
    assert r.status_code == 200 and len(outbox) == 0
    local = user_with_policy(LOCAL)
    r = client.json.post("/api/v1/users/password_recovery", json.dumps({"username": local.username}))
    assert r.status_code == 200 and len(outbox) == 1


def test_password_from_recovery_blocked_for_service(client):
    svc = user_with_policy("service")
    svc.token = "recovery-token-1"
    svc.save()
    r = client.json.post("/api/v1/users/change_password_from_recovery",
                         json.dumps({"token": "recovery-token-1", "password": "x" * 20}))
    assert r.status_code == 400


# --- admin only from ADMIN_NETWORKS --------------------------------------------
def test_admin_hidden_outside_networks(client):
    assert client.get("/admin/").status_code == 404
    assert client.get("/admin/", REMOTE_ADDR="10.99.0.5").status_code in (200, 302)


# --- invitation method (frontend) ------------------------------------------------
def test_invitation_method(client):
    from taiga_contrib_authcore import registry
    if registry.methods() != ["idp", "password"]:
        pytest.skip("needs oidcmulti + mfa")
    make_idp("tine-b", email_domains=["partner.test"])
    m1 = f.MembershipFactory(user=None, email="bob@partner.test")
    m2 = f.MembershipFactory(user=None, email="carla@freelancer.test")
    r = client.get(f"/api/v1/auth-ext/core/invitation/{m1.token}")
    assert r.json() == {"method": "idp", "idp": "tine-b", "label": "tine-b", "logo_url": ""}
    r = client.get(f"/api/v1/auth-ext/core/invitation/{m2.token}")
    assert r.json() == {"method": "password"} and "freelancer" not in r.content.decode()
    assert client.get("/api/v1/auth-ext/core/invitation/nope").status_code == 404


# --- operations commands ---------------------------------------------------------------
def test_assign_idp_command():
    from django.core.management import call_command
    idp = make_idp("tine-a", email_domains=["intern.test"])
    u1 = user_with_policy("local_mfa", email="u1@intern.test")
    u2 = user_with_policy("breakglass", email="u2@intern.test")
    u3 = user_with_policy("local_mfa", email="u3@freelancer.test")
    call_command("authcore_assign_idp", domain="intern.test", idp="tine-a")  # dry-run
    u1.auth_policy.refresh_from_db()
    assert u1.auth_policy.mode == "local_mfa"
    call_command("authcore_assign_idp", domain="intern.test", idp="tine-a", apply=True)
    for u in (u1, u2, u3):
        u.auth_policy.refresh_from_db()
    assert (u1.auth_policy.mode, u2.auth_policy.mode, u3.auth_policy.mode) == ("idp", "breakglass", "local_mfa")


def test_rotate_keys_command(settings):
    from cryptography.fernet import Fernet
    from django.core.management import call_command
    old = settings.TAIGA_AUTH["ENC_KEYS"][0]
    idp = make_idp("rot")
    new = Fernet.generate_key().decode()
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "ENC_KEYS": [new, old]}
    call_command("authcore_rotate_keys")
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "ENC_KEYS": [new]}
    idp.refresh_from_db()
    assert idp.client_secret == "s3cret"


def test_cleanup_command():
    from django.core.management import call_command
    call_command("authcore_cleanup")
