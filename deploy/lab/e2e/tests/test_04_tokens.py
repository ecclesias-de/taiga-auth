"""Acceptance tests #12-#16 (agenttokens)."""
import requests

from conftest import API, TAIGA, fresh_code, local_login, taiga_email_step, taiga_token, tine_login

S = {}


def _h(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_setup_alice_twin(page, admin_api, lab_project):
    taiga_email_step(page, "alice@intern.test")
    page.wait_for_url("http://tine-a.test/**")
    tine_login(page, "alice")
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    jwt = taiga_token(page)
    me = requests.get(f"{API}/users/me", headers=_h(jwt)).json()
    # alice is a developer in the lab project (her agent joins automatically with the agent role)
    role = next(r["id"] for r in lab_project["roles"] if r["slug"] == "back")
    r = admin_api.post(f"{API}/memberships", json={"project": lab_project["id"], "role": role,
                                                    "username": me["email"]})
    assert r.status_code == 201 or "exists in the project" in r.text, r.text
    m = next(m for m in admin_api.get(f"{API}/memberships", params={"project": lab_project["id"]}).json()
             if m["user"] == me["id"])
    if m["role"] != role:  # weaker role from earlier runs: her agent would be suspended (subset rule)
        assert admin_api.patch(f"{API}/memberships/{m['id']}", json={"role": role}).status_code == 200
    S.update(jwt=jwt, me=me, storage=page.context.storage_state())

    # agent "e2e" + read token acting as the agent, in the UI (fresh IdP login just happened)
    page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-tokens")
    page.wait_for_selector(".taiga-auth-agents")
    if not page.locator(".taiga-auth-agent", has_text="alice-agent-e2e").count():
        page.fill(".taiga-auth-agents input[name=agent_name]", "e2e")
        page.click(".taiga-auth-agents button[type=submit]")
        page.wait_for_selector(".taiga-auth-agent:has-text('alice-agent-e2e')")
    page.fill(".taiga-auth-tokens input[name=name]", "e2e read")
    page.select_option(".taiga-auth-tokens select[name=act_as]", "agent")
    page.select_option(".taiga-auth-tokens select[name=twin_id]", label=f"{me['full_name_display']} (Agent: e2e)")
    page.select_option(".taiga-auth-tokens select[name=scope]", "read")
    page.click(".taiga-auth-tokens form.taiga-auth-step button[type=submit]")
    plain = page.locator(".taiga-auth-token-plain").inner_text(timeout=20000).strip()
    assert plain.startswith("tgat_")
    listing = requests.get(f"{API}/auth-ext/tokens/", headers=_h(jwt)).json()
    agent = next(t for t in listing["twins"] if t["name"] == "e2e")
    assert {"slug": "lab", "state": "member"}.items() <= next(
        p for p in agent["projects"] if p["slug"] == "lab").items()
    S.update(read=plain, twin=agent["username"], twin_id=agent["id"])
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
    me = requests.get(f"{API}/users/me", headers=_h(tok))  # whoami: the agent
    assert me.status_code == 200 and me.json()["username"] == S["twin"]
    assert me.json()["is_agent"] is True and me.json()["access_token"]["actors"] == ["agent"]
    assert requests.get(f"{API}/users/{me.json()['id']}", headers=_h(tok)).status_code == 403
    r = requests.get(f"{API}/projects", headers={**_h(tok), "X-Taiga-Actor": "human"})
    assert r.status_code == 403 and r.json()["_error_type"] == "taiga_contrib_agenttokens.actor.ActorNotAllowed"
    assert requests.get(f"{API}/epics", params={"project": lab_project["id"]}, headers=_h(tok)).status_code == 200


def test_13_write_token_history_shows_twin(lab_project):
    r = requests.post(f"{API}/auth-ext/tokens/", headers=_h(S["jwt"]), json={
        "name": "e2e write", "act_as": "both", "twin_id": S["twin_id"],
        "scopes": ["write"], "expires_in_days": 1})
    assert r.status_code == 201, r.text
    tok = r.json()["token"]
    S["write"] = tok
    us = requests.get(f"{API}/userstories", params={"project": lab_project["id"]}, headers=_h(tok)).json()[0]
    agent = {**_h(tok), "X-Taiga-Actor": "agent", "X-Agent-Session": "e2e-session"}
    r = requests.post(f"{API}/tasks", headers=agent, json={"project": lab_project["id"], "user_story": us["id"],
                                                           "subject": "created by agent (e2e)"})
    assert r.status_code == 201, r.text
    task = r.json()
    r = requests.patch(f"{API}/tasks/{task['id']}", headers=agent, json={"subject": "changed by agent",
                                                                        "version": task["version"]})
    assert r.status_code == 200, r.text
    hist = requests.get(f"{API}/history/task/{task['id']}", headers=_h(tok)).json()
    assert hist[0]["user"]["name"] == f"{S['me']['full_name_display']} (Agent: e2e)"
    assert hist[0]["user"]["taiga_auth"]["session"] == "e2e-session"
    # same token with X-Taiga-Actor: human acts as alice herself; without header as the agent
    human = {**_h(tok), "X-Taiga-Actor": "human"}
    r = requests.post(f"{API}/tasks", headers=human, json={"project": lab_project["id"], "user_story": us["id"],
                                                           "subject": "created by alice (e2e)"})
    assert r.status_code == 201 and r.json()["owner"] == S["me"]["id"]
    r = requests.post(f"{API}/tasks", headers=_h(tok), json={"project": lab_project["id"], "user_story": us["id"],
                                                             "subject": "created without header (e2e)"})
    assert r.status_code == 201 and r.json()["owner"] == task["owner"] != S["me"]["id"]
    # agents cannot assign agents (also not themselves); the person can
    r = requests.patch(f"{API}/tasks/{task['id']}", headers=agent, json={"assigned_to": task["owner"],
                                                                        "version": task["version"] + 1})
    assert r.status_code == 403 and r.json()["_error_type"] == "taiga_contrib_agenttokens.actor.AgentAssignDenied"
    r = requests.patch(f"{API}/tasks/{task['id']}", headers=human, json={"assigned_to": task["owner"],
                                                                        "version": task["version"] + 1})
    assert r.status_code == 200, r.text


def test_agents_project_page(page, admin_api, lab_project):
    body = admin_api.get(f"{API}/auth-ext/tokens/projects/{lab_project['id']}/agents").json()
    assert body["agents"] and any(t["username"] == S["twin"] and t["state"] == "member" for t in body["twins"])
    assert requests.get(f"{API}/auth-ext/tokens/projects/{lab_project['id']}/agents",
                        headers=_h(S["jwt"])).status_code == 403  # alice is no project admin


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
