#!/usr/bin/env python3
"""Get precise selector info: textarea placeholder, send button's outer HTML."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(15000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(3000)

    textarea = page.locator("textarea").last
    print("textarea placeholder:", textarea.get_attribute("placeholder"))
    print("textarea class:", textarea.get_attribute("class"))

    # find the send button near the textarea - look for a button with an svg icon near bottom
    buttons = page.locator("button")
    print("total buttons:", buttons.count())
    for i in range(buttons.count()):
        b = buttons.nth(i)
        box = b.bounding_box()
        if box and box["y"] > 900:
            print(f"button[{i}] class={b.get_attribute('class')!r} aria-label={b.get_attribute('aria-label')!r} box={box}")

    browser.close()
print("DONE")
