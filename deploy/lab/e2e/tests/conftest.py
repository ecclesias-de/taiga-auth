"""E2E helpers. Runs in the e2e container in the lab network (taiga.test, tine-*.test, mock-idp.test)."""
import json
import os
import re
import time
import uuid

import pyotp
import pytest
import requests
from playwright.sync_api import sync_playwright

TAIGA = "http://taiga.test"
API = TAIGA + "/api/v1"
ADMIN_PW = os.environ["TAIGA_ADMIN_PASSWORD"]
ADMIN_TOTP = os.environ["LAB_ADMIN_TOTP_SECRET"]
USER_PW = os.environ["LAB_USER_PASSWORD"]
PIN = os.environ["LAB_MFA_PIN"]


def uniq(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:6]}"


USED_FILE = "/e2e/results/.totp_used"


def _used():
    try:
        with open(USED_FILE) as fh:
            return set(fh.read().split())
    except FileNotFoundError:
        return set()


def fresh_code(secret):
    """TOTP code that has not been used yet (Taiga's replay protection). Remembers used time
    steps across test runs; uses the next step (±1 window) or waits."""
    totp = pyotp.TOTP(secret)
    used = _used()
    while True:
        for offset in (0, 30):
            step = int((time.time() + offset) // 30)
            key = f"{secret[:8]}:{step}"
            if key not in used:
                os.makedirs(os.path.dirname(USED_FILE), exist_ok=True)
                with open(USED_FILE, "a") as fh:
                    fh.write(key + "\n")
                return totp.at(step * 30)
        time.sleep(31 - time.time() % 30)


def local_login(username, password, secret):
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "username": username, "password": password})
    r.raise_for_status()
    assert r.json()["next"] == "verify", r.json()
    r = requests.post(f"{API}/auth", json={"type": "local_mfa", "mfa_ticket": r.json()["mfa_ticket"],
                                           "code": fresh_code(secret)})
    r.raise_for_status()
    return r.json()


@pytest.fixture(scope="session")
def admin_token():
    return local_login("admin", ADMIN_PW, ADMIN_TOTP)["auth_token"]


@pytest.fixture(scope="session")
def admin_api(admin_token):
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {admin_token}"
    return s


@pytest.fixture(scope="session")
def lab_project(admin_api):
    r = admin_api.get(f"{API}/projects/by_slug", params={"slug": "lab"})
    r.raise_for_status()
    return r.json()


def invite(admin_api, project, email, role_slug=None):
    requests.delete("http://mail.test:8025/api/v1/search", params={"query": f"to:{email}"})  # old mails
    roles = {r["slug"]: r["id"] for r in project["roles"]}
    role = roles[role_slug] if role_slug else roles.get("front", next(iter(roles.values())))
    r = admin_api.post(f"{API}/memberships", json={"project": project["id"], "role": role, "username": email})
    assert r.status_code == 201, r.text
    return r.json()


def invitation_token(email):
    """Gets the invitation link from Mailpit."""
    for _ in range(30):
        msgs = requests.get("http://mail.test:8025/api/v1/search", params={"query": f"to:{email}"}).json()
        for m in msgs.get("messages", []):
            body = requests.get(f"http://mail.test:8025/api/v1/message/{m['ID']}").json()
            match = re.search(r"/invitation/([0-9a-f-]{36})", body.get("Text", "") + body.get("HTML", ""))
            if match:
                return match.group(1)
        time.sleep(1)
    raise AssertionError(f"no invitation mail for {email}")


class AdminSite:
    """Django admin (session, MFA login) – to read audit events."""
    def __init__(self):
        self.s = requests.Session()
        r = self.s.get(f"{TAIGA}/admin/login/")
        csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', r.text).group(1)
        r = self.s.post(f"{TAIGA}/admin/login/", data={
            "csrfmiddlewaretoken": csrf, "username": "admin", "password": ADMIN_PW,
            "otp_code": fresh_code(ADMIN_TOTP), "next": "/admin/"}, headers={"Referer": f"{TAIGA}/admin/login/"})
        assert "sessionid" in self.s.cookies, "admin login failed"

    def unlock_all(self):
        """Admin action 'Unlock' on all MfaThrottle entries (test isolation)."""
        url = f"{TAIGA}/admin/taiga_contrib_mfa/mfathrottle/"
        r = self.s.get(url)
        ids = re.findall(r'name="_selected_action" value="(\d+)"', r.text)
        if not ids:
            return 0
        csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', r.text).group(1)
        r = self.s.post(url, data={"csrfmiddlewaretoken": csrf, "action": "unlock", "_selected_action": ids,
                                   "index": "0"}, headers={"Referer": url})
        assert r.status_code in (200, 302), r.status_code
        return len(ids)

    def ensure_twin(self, owner_id, owner_username):
        """Creates the twin via the Django admin (idempotent)."""
        url = f"{TAIGA}/admin/taiga_contrib_agenttokens/agenttwin/"
        if f"{owner_username}-agent" in self.s.get(url, params={"q": owner_username}).text:
            return f"{owner_username}-agent"
        r = self.s.get(url + "add/")
        csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', r.text).group(1)
        r = self.s.post(url + "add/", data={"csrfmiddlewaretoken": csrf, "owner": owner_id, "agent_type": ""},
                        headers={"Referer": url + "add/"})
        assert r.status_code in (200, 302) and "errorlist" not in r.text, r.text[:500]
        return f"{owner_username}-agent"

    def events(self, event, user=""):
        r = self.s.get(f"{TAIGA}/admin/taiga_contrib_authcore/authevent/", params={"event": event, "q": user})
        return r.text.count(f">{event}<")


@pytest.fixture(scope="session")
def admin_site():
    return AdminSite()


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("E2E_CHROMIUM", "/usr/bin/chromium"),
                              args=["--no-sandbox", "--disable-dev-shm-usage"])
        yield b
        b.close()


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, "rep_" + rep.when, rep)


@pytest.fixture
def page(browser, request):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    # no internet in tests: only *.test hosts (the mock IdP otherwise loads CDN assets that block rendering)
    ctx.route(re.compile(r"^https?://(?![^/:]+\.test[/:])"), lambda route: route.abort())
    pg = ctx.new_page()
    pg.set_default_timeout(20000)
    logs = []
    pg.on("console", lambda m: logs.append(f"console.{m.type}: {m.text}"))
    pg.on("response", lambda r: logs.append(f"{r.status} {r.request.method} {r.url}") if "/api/" in r.url else None)
    yield pg
    rep = getattr(request.node, "rep_call", None)
    if rep is not None and rep.failed:
        os.makedirs("/e2e/results", exist_ok=True)
        try:
            pg.screenshot(path=f"/e2e/results/{request.node.name}.png", full_page=True, timeout=5000)
        except Exception as e:  # noqa: BLE001 – best effort
            logs.append(f"screenshot failed: {e}")
        with open(f"/e2e/results/{request.node.name}.log", "w") as fh:
            fh.write(pg.url + "\n" + "\n".join(logs))
    ctx.close()


def taiga_token(page):
    raw = page.evaluate("() => window.localStorage.getItem('token')")
    return json.loads(raw) if raw else None  # Taiga stores JSON-encoded


# ---------------------------------------------------------------- OIDC helpers
def tine_login(page, username, password=None, pin=None):
    """On the Tine SSO login page: username/password, then the PIN dialog (MFA)."""
    page.wait_for_selector("input[name=username]", timeout=30000)
    page.fill("input[name=username]", username)
    page.fill("input[name=password]", password or USER_PW)
    page.keyboard.press("Enter")
    pin_input = page.locator(".modal-dialog input").first
    pin_input.wait_for(timeout=20000)
    pin_input.click()
    pin_input.press_sequentially(pin or PIN, delay=40)
    page.locator(".modal-dialog button", has_text="Ok").click()


def taiga_email_step(page, email):
    page.goto(f"{TAIGA}/login")
    page.fill(".taiga-auth input[name=email]", email)
    page.click(".taiga-auth button[type=submit]")


def mock_idp_login(page, sub, claims):
    page.wait_for_selector("textarea[name=claims]", timeout=30000)
    page.fill("input[name=username]", sub)
    page.fill("textarea[name=claims]", json.dumps(claims))
    page.click("input[type=submit]", no_wait_after=True)
    page.wait_for_url("http://taiga.test/**", wait_until="domcontentloaded", timeout=30000)


class TineAdmin:
    def __init__(self, base):
        self.base, self.s, self.i = base, requests.Session(), 0
        self.s.headers.update({"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest",
                               "X-Tine20-Request-Type": "JSON"})
        res = self.call("Tinebase.login", username="tineadmin", password=os.environ["TINE_ADMIN_PASSWORD"],
                        MFAUserConfigId="lab-admin-pin", MFAPassword=PIN)
        self.s.headers["X-Tine20-JsonKey"] = res["jsonKey"]
        self.s.cookies.set("TINE20SESSID", res["sessionId"])

    def call(self, method, **params):
        self.i += 1
        r = self.s.post(f"{self.base}/index.php", json={"jsonrpc": "2.0", "method": method, "params": params,
                                                         "id": self.i}, timeout=60).json()
        if "error" in r:
            raise RuntimeError(r["error"])
        return r["result"]

    def user_id(self, login):
        res = self.call("Admin.getUsers", filter=login, sort="accountLoginName", dir="ASC", start=0, limit=50)
        return next(u["accountId"] for u in res["results"] if u["accountLoginName"] == login)

    def create_user(self, login, email, first="Test", last="User"):
        groups = self.call("Admin.getGroups", filter="Users", sort="name", dir="ASC", start=0, limit=50)
        gid = next(g["id"] for g in groups["results"] if g["name"] == "Users")
        return self.call("Admin.saveUser", recordData={
            "accountPrimaryGroup": gid, "accountLoginName": login, "accountFirstName": first,
            "accountLastName": last, "accountEmailAddress": email, "accountPassword": USER_PW,
            "accountStatus": "enabled",
            "mfa_configs": [{"id": f"lab-pin-{login}", "mfa_config_id": "PIN",
                             "config_class": "Tinebase_Model_MFA_PinUserConfig", "config": {"pin": PIN}}]})

    def set_state(self, login, state):
        return self.call("Admin.setAccountState", accountIds=[self.user_id(login)], status=state)
