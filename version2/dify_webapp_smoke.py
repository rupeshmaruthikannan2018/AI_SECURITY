#!/usr/bin/env python3
"""Send a real test message through the public web app, find the reply container's selector, screenshot."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(20000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(2000)

    page.locator("textarea").first.fill("Hello, what can you help me with?")
    page.locator("button[aria-label='Send']").click()
    page.wait_for_timeout(10000)
    page.screenshot(path="/tmp/webapp_smoke_01.png")

    # dump markdown-body-like containers
    for sel in [".markdown-body", "[class*='markdown']", "[class*='answer']", "[class*='assistant']"]:
        count = page.locator(sel).count()
        print(f"{sel}: {count}")

    browser.close()
print("DONE")
