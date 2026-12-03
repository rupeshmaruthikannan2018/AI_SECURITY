#!/usr/bin/env python3
"""Use 'Jump to this node' to open the real LLM node panel, then set CONTEXT to the KR node's output."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto("http://127.0.0.1:3080/signin", timeout=30000)
    page.wait_for_timeout(1000)
    page.fill("input[name='email']", "admin@local.test")
    page.fill("input[name='password']", "<DIFY_ADMIN_PASSWORD>")
    page.click("button[type='submit']")
    page.wait_for_timeout(3000)

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)

    # hover the LLM row in the NEXT STEP section to reveal "Jump to this node", then click it
    page.mouse.move(1350, 564, steps=10)
    page.wait_for_timeout(500)
    page.mouse.click(1483, 564)  # "Jump to this node" button position
    page.wait_for_timeout(1200)
    page.screenshot(path="/tmp/dify_ctx2_01_jumped.png")

    browser.close()
print("DONE")
