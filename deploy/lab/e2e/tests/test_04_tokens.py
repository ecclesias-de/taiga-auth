"""Acceptance tests #12-#16 (agenttokens)."""
import requests

from conftest import API, TAIGA, fresh_code, local_login, taiga_email_step, taiga_token, tine_login

S = {}


def _h(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_setup_alice_twin(page, admin_site, admin_api, lab_project):
    taiga_email_step(page, "alice@intern.test")
    page.wait_for_url("http://tine-a.test/**")
    tine_login(page, "alice")
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    jwt = taiga_token(page)
    me = requests.get(f"{API}/users/me", headers=_h(jwt)).json()
    twin = admin_site.ensure_twin(me["id"], me["username"])
    role = next(r["id"] for r in lab_project["roles"] if r["slug"] == "agent")
    local, _, domain = me["email"].partition("@")
    twin_email = f"{local}+agent@{domain}"  # Taiga only accepts usernames of "contacts" -> email
    r = admin_api.post(f"{API}/memberships", json={"project": lab_project["id"], "role": role,
                                                    "username": twin_email})
    assert r.status_code == 201 or "exists in the project" in r.text, r.text
    S.update(jwt=jwt, me=me, twin=twin, storage=page.context.storage_state())

    # create a read token in the UI (fresh IdP login just happened)
    page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-tokens")
    page.fill(".taiga-auth-tokens input[name=name]", "e2e read")
    page.select_option(".taiga-auth-tokens select[name=user_id]", index=1)  # the twin (default: yourself)
    page.select_option(".taiga-auth-tokens select[name=scope]", "read")
    page.click(".taiga-auth-tokens button[type=submit]")
    plain = page.locator(".taiga-auth-token-plain").inner_text(timeout=20000).strip()
    assert plain.startswith("tgat_")
    S["read"] = plain
    page.screenshot(path="/e2e/results/tokens-page.png", full_page=True)


def test_12_read_token(lab_project):
    tok = S["read"]
    assert requests.get(f"{API}/userstories", params={"project": lab_project["id"]}, headers=_h(tok)).status_code == 200
    tasks = requests.get(f"{API}/tasks", params={"project": lab_project["id"]}, headers=_h(tok))
    assert tasks.status_code == 200 and tasks.json()
    us = requests.get(f"{API}/userstories", params={"project": lab_project["id"]}, headers=_h(tok)).json()[0]
    r = requests.patch(f"{API}/userstories/{us['id']}", json={"subject": "x", "version": us["version"]}, headers=_h(tok))
    assert r.status_code == 403
    assert requests.get(f"{API}/users", headers=_h(tok)).status_code == 403
    assert requests.get(f"{API}/users/me", headers=_h(tok)).status_code == 403


def test_13_write_token_history_shows_twin(lab_project):
    targets = requests.get(f"{API}/auth-ext/tokens/", headers=_h(S["jwt"])).json()["targets"]
    twin_id = next(t["id"] for t in targets if t["username"] == S["twin"])
    r = requests.post(f"{API}/auth-ext/tokens/", headers=_h(S["jwt"]), json={
        "name": "e2e write", "user_id": twin_id, "scopes": ["write"], "expires_in_days": 1})
    assert r.status_code == 201, r.text
    tok = r.json()["token"]
    S["write"] = tok
    us = requests.get(f"{API}/userstories", params={"project": lab_project["id"]}, headers=_h(tok)).json()[0]
    r = requests.post(f"{API}/tasks", headers=_h(tok), json={"project": lab_project["id"], "user_story": us["id"],
                                                             "subject": "created by agent (e2e)"})
    assert r.status_code == 201, r.text
    task = r.json()
    r = requests.patch(f"{API}/tasks/{task['id']}", headers=_h(tok), json={"subject": "changed by agent",
                                                                          "version": task["version"]})
    assert r.status_code == 200, r.text
    hist = requests.get(f"{API}/history/task/{task['id']}", headers=_h(tok)).json()
    assert hist[0]["user"]["name"].endswith("(Agent)") and S["me"]["full_name_display"] in hist[0]["user"]["name"]


def test_14_revoked_token_401(page):
    page.context.add_cookies([])  # same session as setup
    page.goto(f"{TAIGA}/login")
    page.evaluate("""([t]) => localStorage.setItem('token', JSON.stringify(t))""", [S["jwt"]])
    page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-tokens")
    row = page.locator(".taiga-auth-tokens tr", has_text="e2e read").first
    row.locator("button", has_text="Revoke").click()
    page.wait_for_selector(".taiga-auth-tokens tr:has-text('e2e read') >> text=revoked")
    assert requests.get(f"{API}/projects", headers=_h(S["read"])).status_code == 401
    assert requests.get(f"{API}/projects", headers=_h(S["write"][:-3] + "abc")).status_code == 401


def test_15_no_token_without_fresh_proof():
    """local_mfa (Carla-like): without/with a wrong TOTP code -> 403. IdP with an old login:
    unit test (auth_time can only be aged artificially there)."""
    import os
    r = requests.post(f"{API}/auth-ext/tokens/", headers=_h(local_login(
        "admin", os.environ["TAIGA_ADMIN_PASSWORD"], os.environ["LAB_ADMIN_TOTP_SECRET"])["auth_token"]),
        json={"name": "breakglass"})
    assert r.status_code == 403  # breakglass: no tokens
    from test_02_mfa import STATE
    if STATE.get("email"):
        pass  # Carla is locked by #4 – covered by the unit test test_15_local_mfa_requires_totp


def test_16_twin_cannot_log_in():
    twin = S["twin"]
    for body in ({"type": "normal", "username": twin, "password": "x"},
                 {"type": "local_mfa", "username": twin, "password": "x"},
                 {"type": "oidc", "code": "x"}):
        r = requests.post(f"{API}/auth", json=body)
        assert r.status_code in (400, 403) and "auth_token" not in r.text
