"""Rollback probe: with TAIGA_AUTH_ENABLED=False on back AND front, Taiga's own login works.
Usage (lab recreated with TAIGA_AUTH_ENABLED=False):
  docker compose --env-file .env.lab --profile test run --rm --entrypoint python e2e tools/rollback_probe.py
"""
import re
import sys

sys.path.insert(0, "/e2e/tests")
from conftest import ADMIN_PW, TAIGA  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/chromium", args=["--no-sandbox", "--disable-dev-shm-usage"])
    ctx = b.new_context()
    ctx.route(re.compile(r"^https?://(?![^/:]+\.test[/:])"), lambda route: route.abort())
    pg = ctx.new_page()
    pg.goto(f"{TAIGA}/login")
    pg.wait_for_selector("input[name=username]", timeout=30000)
    print("taiga-auth mask present:", pg.locator(".taiga-auth").count(), "| window.taigaAuth:",
          pg.evaluate("() => !!window.taigaAuth"))
    pg.fill("input[name=username]", "admin")
    pg.fill("input[name=password]", ADMIN_PW)
    pg.locator("button[type=submit]").first.click()
    pg.wait_for_function("() => !!window.localStorage.getItem('token')", timeout=30000)
    print("standard UI login ok")
    b.close()
