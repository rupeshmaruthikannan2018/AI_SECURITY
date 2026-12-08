#!/usr/bin/env python3
"""Open the public Web App chat page and inspect the real DOM for input/send/reply selectors."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(15000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(3000)
    page.screenshot(path="/tmp/webapp_dom_01.png")

    # dump some candidate selectors
    for sel in ["textarea", "input[type='text']", "button[type='submit']", "[contenteditable='true']"]:
        count = page.locator(sel).count()
        print(f"{sel}: {count}")

    browser.close()
print("DONE")
