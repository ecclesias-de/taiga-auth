"""Plugin combinations (front + back with the same TAIGA_AUTH_PLUGINS).

Only runs with E2E_PLUGINS set (deploy/lab/bootstrap/e2e-matrix.sh recreates taiga-back/-async/-front
with that plugin list). Skipped in the normal run (all plugins, tests 01-04).
Does not use fixtures that need a specific plugin (admin_api needs mfa).
"""
import os
import re

import pytest
import requests

from conftest import ADMIN_PW, ADMIN_TOTP, API, TAIGA, fresh_code, taiga_email_step, taiga_token, tine_login

RAW = os.environ.get("E2E_PLUGINS")
pytestmark = pytest.mark.skipif(RAW is None, reason="only in the plugin matrix (E2E_PLUGINS)")
PLUGINS = {p.strip() for p in (RAW or "").split(",") if p.strip()}
MFA, OIDC, TOKENS = "mfa" in PLUGINS, "oidcmulti" in PLUGINS, "agenttokens" in PLUGINS
EXPECTED_METHODS = [m for m, on in (("idp", OIDC), ("password", MFA)) if on]


def test_backend_methods():
    assert requests.get(f"{API}/auth-ext/core/methods").json() == {"methods": EXPECTED_METHODS}


def test_front_registry_and_settings_pages(page):
    page.goto(f"{TAIGA}/login")
    page.wait_for_selector(".taiga-auth input[name=email]")
    methods = page.evaluate("() => window.taigaAuth.methods()")
    assert sorted(methods) == sorted(EXPECTED_METHODS)
    slugs = page.evaluate("() => (window.taigaContribPlugins || []).map(p => p.slug)")
    assert ("taiga-auth-security" in slugs) == MFA
    assert ("taiga-auth-tokens" in slugs) == TOKENS


def test_idp_address(page):
    taiga_email_step(page, "alice@intern.test")
    if OIDC:
        page.wait_for_url("http://tine-a.test/**")
    elif MFA:
        page.wait_for_selector(".taiga-auth input[name=password]")
    else:
        assert "no sign-in method" in page.locator(".taiga-auth-error").inner_text()


def test_local_address(page):
    taiga_email_step(page, "admin@taiga.test")
    if MFA:
        page.wait_for_selector(".taiga-auth input[name=password]")
    else:
        assert "no sign-in method" in page.locator(".taiga-auth-error").inner_text()
        assert page.locator(".taiga-auth input[name=password]").count() == 0


@pytest.mark.skipif(not MFA, reason="needs mfa")
def test_local_login_ui(page):
    taiga_email_step(page, "admin@taiga.test")
    page.fill(".taiga-auth input[name=password]", ADMIN_PW)
    page.click(".taiga-auth button[type=submit]")
    page.fill(".taiga-auth input[name=code]", fresh_code(ADMIN_TOTP))
    page.click(".taiga-auth button[type=submit]")
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    assert requests.get(f"{API}/users/me", headers={"Authorization": f"Bearer {taiga_token(page)}"}).ok


@pytest.mark.skipif(not OIDC, reason="needs oidcmulti")
def test_idp_login_ui(page):
    taiga_email_step(page, "alice@intern.test")
    page.wait_for_url("http://tine-a.test/**")
    tine_login(page, "alice")
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    me = requests.get(f"{API}/users/me", headers={"Authorization": f"Bearer {taiga_token(page)}"}).json()
    assert me["email"] == "alice@intern.test"
    if TOKENS:
        # tokens page works without mfa; the reauth capability comes from taiga-auth-oidc
        page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-tokens")
        page.wait_for_selector(".taiga-auth-tokens input[name=name]")
        assert page.evaluate("() => !!window.taigaAuth.capability('reauth')")


def test_admin_login_needs_mfa():
    s = requests.Session()
    r = s.get(f"{TAIGA}/admin/login/")
    csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', r.text).group(1)
    data = {"csrfmiddlewaretoken": csrf, "username": "admin", "password": ADMIN_PW, "next": "/admin/"}
    if MFA:
        data["otp_code"] = fresh_code(ADMIN_TOTP)
    r = s.post(f"{TAIGA}/admin/login/", data=data, headers={"Referer": f"{TAIGA}/admin/login/"})
    assert ("sessionid" in s.cookies) == MFA
    if not MFA:
        assert "requires the mfa plugin" in r.text
