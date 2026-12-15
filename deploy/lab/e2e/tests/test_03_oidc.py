"""Acceptance tests #1, #2, #8, #9, #10, #11, #17 (oidcmulti)."""
import re
from urllib.parse import urlparse

import requests

from conftest import (API, TAIGA, TineAdmin, invitation_token, invite, mock_idp_login, taiga_email_step,
                      taiga_token, tine_login, uniq)


def _me(page):
    r = requests.get(f"{API}/users/me", headers={"Authorization": f"Bearer {taiga_token(page)}"})
    assert r.status_code == 200, r.text
    return r.json()


def _error_shown(page, text):
    page.wait_for_selector(f".taiga-auth-error >> text={text}", timeout=20000)


# --- #1 -------------------------------------------------------------------------
def test_01_alice_via_tine_a_with_pin(page, admin_site):
    taiga_email_step(page, "alice@intern.test")
    page.wait_for_url("http://tine-a.test/**")
    tine_login(page, "alice")
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    assert urlparse(page.url).hostname == "taiga.test" and "oidc_code" not in page.url
    assert _me(page)["email"] == "alice@intern.test"
    html = admin_site.s.get(f"{TAIGA}/admin/taiga_contrib_authcore/externalidentity/", params={"q": "alice"}).text
    assert "tine-a" in html.lower() or "Tine A" in html


# --- #2 -------------------------------------------------------------------------
def test_02_bob_invited_accepts_via_tine_b(page, admin_api, lab_project):
    # new partner user per run (Bob from the bootstrap has a Taiga account after the first run;
    # Taiga then adds him directly instead of inviting)
    login = uniq("bob")
    email = f"{login}@partner.test"
    TineAdmin("http://tine-b.test").create_user(login, email, "Bob", "Partner")
    invite(admin_api, lab_project, email)
    token = invitation_token(email)
    page.goto(f"{TAIGA}/invitation/{token}")
    page.click("text=Continue with Partner (Tine B)")
    page.wait_for_url("http://tine-b.test/**")
    tine_login(page, login)
    page.wait_for_url("**/project/lab/**", timeout=30000)
    me = _me(page)
    assert me["email"] == email
    members = admin_api.get(f"{API}/memberships", params={"project": lab_project["id"]}).json()
    assert any(m["user"] == me["id"] for m in members)


# --- mock IdP: #8 #9 #10 #11 ----------------------------------------------------
def _mock_flow(page, sub, claims):
    taiga_email_step(page, claims.get("email", f"{sub}@mock.test") if claims.get("email", "").endswith(
        "@mock.test") else f"{sub}@mock.test")
    page.wait_for_url("http://mock-idp.test/**", wait_until="domcontentloaded")
    mock_idp_login(page, sub, claims)


def test_08_mock_without_amr_rejected(page):
    sub = uniq("noamr")
    _mock_flow(page, sub, {"email": f"{sub}@mock.test", "email_verified": True})
    _error_shown(page, "multi-factor")
    assert taiga_token(page) is None


def test_09_email_unverified_or_foreign_domain_rejected(page, admin_site):
    sub = uniq("unverified")
    _mock_flow(page, sub, {"email": f"{sub}@mock.test", "email_verified": False, "amr": ["otp"]})
    _error_shown(page, "not verified")
    assert taiga_token(page) is None
    sub2 = uniq("foreign")
    _mock_flow(page, sub2, {"email": f"{sub2}@freelancer.test", "email_verified": True, "amr": ["otp"]})
    _error_shown(page, "not verified")
    for s_ in (sub, sub2):
        html = admin_site.s.get(f"{TAIGA}/admin/taiga_contrib_authcore/externalidentity/", params={"q": s_}).text
        assert f'field-sub">{s_}<' not in html


def test_10_mock_claims_alice_email_no_access(page):
    _mock_flow(page, uniq("attacker"), {"email": "alice@intern.test", "email_verified": True, "amr": ["otp"]})
    _error_shown(page, "not verified")  # domain does not belong to the mock IdP
    assert taiga_token(page) is None


def test_11_replay_of_callback_and_code_rejected(page, browser):
    sub = uniq("replay")
    callbacks = []
    page.on("request", lambda r: callbacks.append(r.url) if "/auth-ext/oidc/mock/callback" in r.url else None)
    codes = []
    page.on("request", lambda r: codes.append(r.post_data_json.get("code"))
            if r.url.endswith("/api/v1/auth") and r.method == "POST" and r.post_data_json
            and r.post_data_json.get("type") == "oidc" else None)
    _mock_flow(page, sub, {"email": f"{sub}@mock.test", "email_verified": True, "amr": ["pwd", "otp"]})
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    assert callbacks and codes
    # replay of the callback (same browser, same cookie, logged out) -> expired
    page.evaluate("() => window.localStorage.clear()")
    page.goto(callbacks[0])
    page.wait_for_url(re.compile(r".*/login.*"))
    assert "oidc_error=expired" in page.url
    _error_shown(page, "took too long")
    # replay of the single-use code (even with the browser cookie)
    cookies = {c["name"]: c["value"] for c in page.context.cookies()}
    r = requests.post(f"{API}/auth", json={"type": "oidc", "code": codes[0]}, cookies=cookies)
    assert r.status_code == 400


# --- #17 -------------------------------------------------------------------------
def test_17_alice_disabled_in_tine(page):
    """Phase 1 (documented): no back-channel logout. After deactivation in Tine, a new
    login fails at Tine. An existing Taiga session lasts at most until the refresh token
    expires (12 h). In Taiga, the admin revokes immediately ("Invalidate all tokens")."""
    tine = TineAdmin("http://tine-a.test")
    tine.set_state("alice", "disabled")
    try:
        taiga_email_step(page, "alice@intern.test")
        page.wait_for_url("http://tine-a.test/**")
        page.wait_for_selector("input[name=username]")
        page.fill("input[name=username]", "alice")
        page.fill("input[name=password]", __import__("os").environ["LAB_USER_PASSWORD"])
        page.keyboard.press("Enter")
        page.wait_for_timeout(4000)
        assert urlparse(page.url).hostname == "tine-a.test"
        assert taiga_token(page) is None
    finally:
        tine.set_state("alice", "enabled")
