#!/usr/bin/env python3
"""Inspect the full message structure after a real reply to find a selector that ONLY matches assistant
replies, not the user's own echoed message."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(20000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(2000)

    page.locator("textarea").first.fill("Say the word BANANA and nothing else.")
    page.locator("button[aria-label='Send']").click()
    page.wait_for_timeout(10000)

    mds = page.locator(".markdown-body")
    print("markdown-body count:", mds.count())
    for i in range(mds.count()):
        el = mds.nth(i)
        print(f"--- [{i}] text: {el.inner_text()!r}")
        # climb up a couple of parents to find a distinguishing ancestor class
        html = el.evaluate("""el => {
            let p = el;
            let chain = [];
            for (let i = 0; i < 4 && p; i++) {
                chain.push(p.className);
                p = p.parentElement;
            }
            return chain;
        }""")
        print(f"    ancestor classes: {html}")

    browser.close()
print("DONE")
