import os, sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ["E2E_CHROMIUM"], args=["--no-sandbox"])
    pg = b.new_page(); pg.on("console", lambda m: print("console", m.type, m.text[:300])); pg.goto(sys.argv[1]); pg.wait_for_timeout(5000); pg.screenshot(path="/e2e/results/probe.png")
    print(pg.evaluate("""() => Array.from(document.querySelectorAll('.taiga-auth')).map(e => {
        const path = []; let n = e; while (n && n !== document.body) { path.unshift(n.tagName.toLowerCase() + (n.className && typeof n.className === 'string' ? '.' + n.className.split(' ').slice(0,2).join('.') : '')); n = n.parentElement; }
        return path.slice(-6).join(' > '); })"""))
