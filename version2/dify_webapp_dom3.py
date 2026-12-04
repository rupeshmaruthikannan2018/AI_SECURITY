#!/usr/bin/env python3
"""Check both textareas' bounding boxes to find the visible chat input."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(15000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(3000)

    tas = page.locator("textarea")
    for i in range(tas.count()):
        t = tas.nth(i)
        print(f"textarea[{i}] box={t.bounding_box()} visible={t.is_visible()}")

    browser.close()
print("DONE")
