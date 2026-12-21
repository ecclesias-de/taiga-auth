"""Screenshots for the README (docs/screenshots/), taken in the lab with the E2E browser.

Run via deploy/lab/bootstrap/screenshots.sh (creates the demo accounts first):
  jane@example.org  local account without TOTP (enrollment)
  dora@intern.test  Tine account with allow_local (small "Sign in with password" link)
  alice             developer in the lab project, agent "assistant" (screenshots.sh resets her tokens)
"""
import json
import os
import re
import sys

import requests
from playwright.sync_api import sync_playwright

sys.path.insert(0, "/e2e/tests")
from conftest import ADMIN_PW, ADMIN_TOTP, API, TAIGA, fresh_code, local_login, tine_login  # noqa: E402

OUT = "/e2e/results/screenshots"
JANE_PW = os.environ.get("DEMO_PASSWORD", "Demo-Password-123!")
os.makedirs(OUT, exist_ok=True)
for _f in os.listdir(OUT):  # files belong to the container user: clean up here, not on the host
    os.remove(os.path.join(OUT, _f))


def shot(page, name, selector=None):
    page.wait_for_timeout(600)  # animations, fonts
    path = f"{OUT}/{name}.png"
    if selector:
        page.locator(selector).first.screenshot(path=path)
    else:
        page.screenshot(path=path)
    print("saved", path)


def new_page(browser, lang=None):
    ctx = browser.new_context(viewport={"width": 1280, "height": 820}, device_scale_factor=1)
    ctx.route(re.compile(r"^https?://(?![^/:]+\.test[/:])"), lambda route: route.abort())
    if lang:  # before the login Taiga uses conf.json "defaultLanguage" (afterwards the user profile)
        def conf(route):
            r = route.fetch()
            data = r.json()
            data["defaultLanguage"] = lang
            route.fulfill(response=r, body=json.dumps(data), headers={**r.headers, "content-type": "application/json"})
        ctx.route(re.compile(r"/conf\.json$"), conf)
    pg = ctx.new_page()
    pg.set_default_timeout(30000)
    return pg


def email_step(page, email):
    page.goto(f"{TAIGA}/login")
    page.fill(".taiga-auth input[name=email]", email)


def logged_in(page):
    page.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    page.wait_for_timeout(1500)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("E2E_CHROMIUM", "/usr/bin/chromium"),
                                    args=["--no-sandbox", "--disable-dev-shm-usage"])

        # --- SSO: email -> IdP -> back to Taiga
        page = new_page(browser)
        email_step(page, "alice@intern.test")
        shot(page, "01-login-email")
        page.click(".taiga-auth button[type=submit]")
        page.wait_for_url("http://tine-a.test/**")
        page.wait_for_selector("input[name=username]")
        page.fill("input[name=username]", "alice")
        shot(page, "02-sso-idp-login")
        tine_login(page, "alice")
        logged_in(page)
        shot(page, "03-sso-signed-in")

        # access tokens + agents (fresh IdP login just happened)
        page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-tokens")
        page.wait_for_selector(".taiga-auth-agents")
        if not page.locator(".taiga-auth-agent", has_text="alice-agent-assistant").count():
            page.fill(".taiga-auth-agents input[name=agent_name]", "assistant")
            page.click(".taiga-auth-agents button[type=submit]")
            page.wait_for_selector(".taiga-auth-agent:has-text('alice-agent-assistant')")
        page.fill(".taiga-auth-tokens input[name=name]", "CI pipeline")
        page.click(".taiga-auth-tokens form.taiga-auth-step button[type=submit]")
        page.wait_for_selector(".taiga-auth-token-plain")
        page.click(".taiga-auth-newtoken a")
        page.fill(".taiga-auth-tokens input[name=name]", "taiga-mcp")
        page.select_option(".taiga-auth-tokens select[name=act_as]", "agent")
        page.select_option(".taiga-auth-tokens select[name=scope]", "write")
        page.fill(".taiga-auth-tokens input[name=expires_in_days]", "14")
        page.click(".taiga-auth-tokens form.taiga-auth-step button[type=submit]")
        plain = page.locator(".taiga-auth-token-plain").inner_text(timeout=20000).strip()
        page.click(".taiga-auth-tokens .taiga-auth-info")  # help text for "Acts as"
        page.wait_for_selector(".taiga-auth-help")
        page.set_viewport_size({"width": 1280, "height": 1500})
        shot(page, "04-access-tokens")
        page.set_viewport_size({"width": 1280, "height": 820})

        # the agent writes a task and a comment; the history shows the agent account
        lab = requests.get(f"{API}/projects/by_slug", params={"slug": "lab"},
                           headers={"Authorization": f"Bearer {plain}"}).json()
        us = requests.get(f"{API}/userstories", params={"project": lab["id"]},
                          headers={"Authorization": f"Bearer {plain}"}).json()[0]
        agent = {"Authorization": f"Bearer {plain}", "X-Taiga-Actor": "agent"}
        task = requests.post(f"{API}/tasks", headers=agent, json={
            "project": lab["id"], "user_story": us["id"], "subject": "Check the login error messages"}).json()
        requests.patch(f"{API}/tasks/{task['id']}", headers=agent, json={
            "version": task["version"], "comment": "Reviewed the messages, two are missing a German text."})
        page.goto(f"{TAIGA}/project/lab/task/{task['ref']}")
        page.wait_for_selector("text=Check the login error messages")
        page.wait_for_timeout(1500)
        shot(page, "14-agent-history")
        page.context.close()

        # --- local account: password -> TOTP setup -> recovery codes
        page = new_page(browser)
        email_step(page, "jane@example.org")
        page.click(".taiga-auth button[type=submit]")
        page.wait_for_selector(".taiga-auth input[name=password]")
        page.fill(".taiga-auth input[name=password]", JANE_PW)
        shot(page, "05-login-password")
        page.click(".taiga-auth button[type=submit]")
        secret = page.locator(".taiga-auth-secret").inner_text().strip()
        shot(page, "06-totp-setup")
        page.fill(".taiga-auth input[name=code]", fresh_code(secret))
        page.click(".taiga-auth button[type=submit]")
        page.wait_for_selector(".taiga-auth-codes")
        shot(page, "07-recovery-codes")
        page.click(".taiga-auth button.taiga-auth-primary")
        logged_in(page)
        page.goto(f"{TAIGA}/user-settings/contrib/taiga-auth-security")
        page.wait_for_selector(".taiga-auth-settings b")
        shot(page, "09-security-settings")
        page.context.close()

        # second login: TOTP code
        page = new_page(browser)
        email_step(page, "jane@example.org")
        page.click(".taiga-auth button[type=submit]")
        page.fill(".taiga-auth input[name=password]", JANE_PW)
        page.click(".taiga-auth button[type=submit]")
        page.wait_for_selector(".taiga-auth input[name=code]")
        page.fill(".taiga-auth input[name=code]", fresh_code(secret)[:3])
        shot(page, "08-login-totp")
        page.context.close()

        # --- IdP account with local login allowed: small link on the email step
        page = new_page(browser)
        email_step(page, "dora@intern.test")
        page.click(".taiga-auth-alt a")
        page.wait_for_selector(".taiga-auth input[name=password]")
        shot(page, "10-password-link")
        page.context.close()

        # --- German (user language "de")
        page = new_page(browser, lang="de")
        email_step(page, "alice@intern.test")
        shot(page, "11-de-login")
        page.context.close()

        # --- Django admin: IdP (username prefix) and login policy (allow_local)
        page = new_page(browser)
        page.goto(f"{TAIGA}/admin/login/")
        page.fill("input[name=username]", "admin")
        page.fill("input[name=password]", ADMIN_PW)
        page.fill("input[name=otp_code]", fresh_code(ADMIN_TOTP))
        page.click("input[type=submit]")
        page.wait_for_url(f"{TAIGA}/admin/")
        page.goto(f"{TAIGA}/admin/taiga_contrib_authcore/identityprovider/")
        page.click("text=tine-b")
        page.wait_for_selector("input[name=username_prefix]")
        page.set_viewport_size({"width": 1280, "height": 1400})
        shot(page, "12-admin-idp")
        page.goto(f"{TAIGA}/admin/taiga_contrib_authcore/userauthpolicy/?q=dora")
        page.click("text=dora")
        page.wait_for_selector("input[name=allow_local]")
        page.set_viewport_size({"width": 1280, "height": 820})
        shot(page, "13-admin-policy")
        page.context.close()

        # --- project admin: agents of the project (Taiga UI as the project admin)
        page = new_page(browser)
        auth = local_login("admin", ADMIN_PW, ADMIN_TOTP)
        page.goto(f"{TAIGA}/login")
        page.evaluate("""([a]) => {
            localStorage.setItem('token', JSON.stringify(a.auth_token));
            localStorage.setItem('refresh', JSON.stringify(a.refresh));
            localStorage.setItem('userInfo', JSON.stringify(a));
        }""", [auth])
        page.goto(f"{TAIGA}/project/lab/admin/contrib/taiga-auth-agents")
        page.wait_for_selector(".taiga-auth-project-agents table")
        shot(page, "15-project-agents")
        page.context.close()
        browser.close()


if __name__ == "__main__":
    main()
