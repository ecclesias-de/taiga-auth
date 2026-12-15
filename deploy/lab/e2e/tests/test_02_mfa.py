"""Acceptance tests #3, #5, #4 (mfa; in this order because #4 locks Carla's account)."""
import time

import pyotp
import requests

from conftest import API, TAIGA, fresh_code, invitation_token, invite, taiga_token, uniq

STATE = {}


def test_03_carla_invited_registers_locally(page, admin_api, lab_project):
    username = uniq("carla")
    email = f"{username}@freelancer.test"
    invite(admin_api, lab_project, email)
    token = invitation_token(email)
    page.goto(f"{TAIGA}/invitation/{token}")
    page.fill(".taiga-auth input[name=username]", username)
    page.fill(".taiga-auth input[name=full_name]", "Carla Freelancer")
    page.fill(".taiga-auth input[name=password]", "Carla-Passwort-123")
    page.fill(".taiga-auth input[name=password2]", "Carla-Passwort-123")
    page.click(".taiga-auth button[type=submit]")
    # TOTP setup: no JWT yet
    secret = page.locator(".taiga-auth-secret").inner_text(timeout=20000).strip()
    assert page.locator(".taiga-auth-qr svg").count() == 1
    assert taiga_token(page) is None
    page.fill(".taiga-auth input[name=code]", fresh_code(secret))
    page.click(".taiga-auth button[type=submit]")
    page.wait_for_selector(".taiga-auth-codes code")
    codes = page.locator(".taiga-auth-codes code").all_inner_texts()
    assert len(codes) == 10
    assert taiga_token(page) is None  # only after "saved"
    page.click("text=I have saved the codes")
    page.wait_for_url("**/project/lab/**", timeout=20000)
    assert taiga_token(page)
    STATE.update(username=username, email=email, secret=secret, codes=codes)

    # new login: email -> password -> TOTP
    page.evaluate("() => window.localStorage.clear()")
    page.goto(f"{TAIGA}/login")
    page.fill(".taiga-auth input[name=email]", email)
    page.click(".taiga-auth button[type=submit]")
    page.fill(".taiga-auth input[name=password]", "Carla-Passwort-123")
    page.click(".taiga-auth button[type=submit]")
    page.fill(".taiga-auth input[name=code]", fresh_code(secret))
    page.click(".taiga-auth button[type=submit]")
    page.wait_for_function("() => !!window.localStorage.getItem('token')")
    me = requests.get(f"{API}/users/me", headers={"Authorization": f"Bearer {taiga_token(page)}"})
    assert me.status_code == 200 and me.json()["username"] == username


def test_03b_security_settings_page(page):
    """userSettings plugin "Security": status visible after login."""
    from conftest import local_login
    data = local_login(STATE["email"], "Carla-Passwort-123", STATE["secret"])
    page.goto(TAIGA + "/login")
    page.evaluate("""([t, r]) => { localStorage.setItem('token', JSON.stringify(t));
                                   localStorage.setItem('refresh', JSON.stringify(r)); }""",
                  [data["auth_token"], data["refresh"]])
    page.goto(TAIGA + "/user-settings/contrib/taiga-auth-security")
    page.wait_for_selector("text=Two-factor authentication")
    assert page.locator(".taiga-auth-settings b", has_text="active").count() == 1
    page.screenshot(path="/e2e/results/security-settings.png")


def _ticket():
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "username": STATE["email"],
                                           "password": "Carla-Passwort-123"})
    assert r.status_code == 200, r.text
    return r.json()["mfa_ticket"]


def test_05_recovery_code_once():
    rc = STATE["codes"][0]
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "mfa_ticket": _ticket(), "recovery_code": rc})
    assert r.status_code == 200 and "auth_token" in r.json()
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "mfa_ticket": _ticket(), "recovery_code": rc})
    assert r.status_code == 400


def test_04_lockout_after_five_wrong_codes(admin_site):
    admin_site.unlock_all()  # earlier test runs from the same IP
    ticket = _ticket()
    for _ in range(5):
        r = requests.post(f"{API}/auth", json={"type": "local_mfa", "mfa_ticket": ticket, "code": "000000"})
        assert r.status_code == 400
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "mfa_ticket": ticket,
                                           "code": fresh_code(STATE["secret"])})
    assert r.status_code == 429
    assert admin_site.events("mfa_locked", STATE["username"]) >= 1
