"""Milestone 2: manual OIDC code flow against Tine (no Taiga plugin). Prints ID-token claims."""
import os, sys, secrets, hashlib, base64, urllib.parse, json
import requests, jwt
from playwright.sync_api import sync_playwright
slug, base, secret, user = sys.argv[1:5]
redirect = f"http://taiga.test/api/v1/auth-ext/oidc/{slug}/callback"
v = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
q = dict(response_type="code", client_id="taiga", redirect_uri=redirect, scope="openid email profile",
         state="st-1", nonce="no-1", code_challenge=ch, code_challenge_method="S256")
captured = {}
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ["E2E_CHROMIUM"], args=["--no-sandbox"])
    pg = b.new_page()
    def on_route(route):
        captured["url"] = route.request.url; route.fulfill(status=200, body="captured")
    pg.route("http://taiga.test/**", on_route)
    pg.goto(base + "/sso/oauth2/authorize?" + urllib.parse.urlencode(q))
    pg.fill("input[name=username]", user)
    pg.fill("input[name=password]", os.environ["LAB_USER_PASSWORD"])
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(3000)
    if "url" not in captured:
        pg.screenshot(path="/e2e/results/tine_step2.png")
        inputs = [e.evaluate("e => e.outerHTML")[:160] for e in pg.query_selector_all("input")]
        print("step2 inputs:", *inputs, sep="\n  ")
        pin = pg.locator(".modal-dialog input").first; pin.click(); pin.press_sequentially(os.environ["LAB_MFA_PIN"], delay=50)
        pg.locator(".modal-dialog button", has_text="Ok").click()
        pg.wait_for_timeout(4000)
    print("redirect:", captured.get("url"))
    pg.screenshot(path="/e2e/results/tine_step3.png")
qs = urllib.parse.parse_qs(urllib.parse.urlparse(captured["url"]).query)
assert qs["state"] == ["st-1"], qs
disc = requests.get(base + "/.well-known/openid-configuration").json()
tok = requests.post(disc["token_endpoint"], auth=("taiga", secret), data=dict(
    grant_type="authorization_code", code=qs["code"][0], redirect_uri=redirect, code_verifier=v)).json()
print("token keys:", sorted(tok))
claims = jwt.decode(tok["id_token"], options={"verify_signature": False})
print("id_token claims:", json.dumps(claims, indent=1))
# PKCE check: same code again with a wrong verifier must fail
bad = requests.post(disc["token_endpoint"], auth=("taiga", secret), data=dict(
    grant_type="authorization_code", code=qs["code"][0], redirect_uri=redirect, code_verifier="x"*50))
print("replay/wrong verifier:", bad.status_code, bad.text[:120])
ui = requests.get(disc["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"]})
print("userinfo:", ui.status_code, ui.text[:400])
