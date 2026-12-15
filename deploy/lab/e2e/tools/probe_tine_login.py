import os, sys, secrets, hashlib, base64, urllib.parse
from playwright.sync_api import sync_playwright
base = sys.argv[1]
v = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
q = dict(response_type="code", client_id="taiga", redirect_uri="http://taiga.test/api/v1/auth-ext/oidc/tine-a/callback",
         scope="openid email profile", state="s1", nonce="n1", code_challenge=ch, code_challenge_method="S256")
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ["E2E_CHROMIUM"], args=["--no-sandbox"])
    pg = b.new_page()
    pg.goto(base + "/sso/oauth2/authorize?" + urllib.parse.urlencode(q))
    pg.wait_for_timeout(4000)
    print(pg.url)
    for el in pg.query_selector_all("input,button"):
        print(el.evaluate("e => e.outerHTML")[:200])
    pg.screenshot(path="/e2e/results/tine_login.png")
