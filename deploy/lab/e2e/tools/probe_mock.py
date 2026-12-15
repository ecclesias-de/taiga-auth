import os
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ["E2E_CHROMIUM"], args=["--no-sandbox"])
    pg = b.new_page()
    pg.goto("http://mock-idp.test/default/authorize?response_type=code&client_id=taiga&redirect_uri=http://taiga.test/x&scope=openid&state=s&nonce=n&code_challenge=abc&code_challenge_method=S256", wait_until="domcontentloaded")
    for el in pg.query_selector_all("input,textarea,button,select"):
        print(el.evaluate("e => e.outerHTML")[:200])
