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
    pg = ctx.new_page()
    pg.set_default_timeout(20000)
    logs = []
    pg.on("console", lambda m: logs.append(f"console.{m.type}: {m.text}"))
    pg.on("response", lambda r: logs.append(f"{r.status} {r.request.method} {r.url}") if "/api/" in r.url else None)
    yield pg
    rep = getattr(request.node, "rep_call", None)
    if rep is not None and rep.failed:
        os.makedirs("/e2e/results", exist_ok=True)
        pg.screenshot(path=f"/e2e/results/{request.node.name}.png", full_page=True)
        with open(f"/e2e/results/{request.node.name}.log", "w") as fh:
            fh.write(pg.url + "\n" + "\n".join(logs))
    ctx.close()


def taiga_token(page):
    raw = page.evaluate("() => window.localStorage.getItem('token')")
    return json.loads(raw) if raw else None  # Taiga stores JSON-encoded
