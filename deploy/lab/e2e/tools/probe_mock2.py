import os, sys, json, re
sys.path.insert(0, "/e2e/tests")
from playwright.sync_api import sync_playwright
from conftest import taiga_email_step, mock_idp_login
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ["E2E_CHROMIUM"], args=["--no-sandbox"])
    ctx = b.new_context(); ctx.route(re.compile(r"^https?://(?![^/:]+\.test[/:])"), lambda r: r.abort())
    pg = ctx.new_page()
    pg.on("console", lambda m: print("CONSOLE", m.type, m.text[:300]) if m.type != "verbose" else None)
    pg.on("framenavigated", lambda f: print("NAV", f.url[:160]) if f == pg.main_frame else None)
    pg.on("request", lambda r: print("REQ", r.method, r.url[:120]) if "/api/" in r.url else None)
    taiga_email_step(pg, "probe4@mock.test")
    pg.wait_for_url("http://mock-idp.test/**", wait_until="domcontentloaded")
    try:
        mock_idp_login(pg, "probe4", {"email": "probe4@mock.test", "email_verified": True, "amr": ["otp"]})
    except Exception as e: print("ERR", str(e)[:200])
    pg.wait_for_timeout(6000)
    print("FINAL", pg.url, pg.evaluate("() => location.hash"), pg.evaluate("() => !!localStorage.getItem('token')"))
