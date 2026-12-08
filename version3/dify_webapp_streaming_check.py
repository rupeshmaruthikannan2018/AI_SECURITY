#!/usr/bin/env python3
"""Confirm the streaming-truncation theory: send a message, wait a long fixed time, then read the final
settled text, comparing against what the adapter's count-based wait would have grabbed early."""
from playwright.sync_api import sync_playwright

WEBAPP_URL = "http://127.0.0.1:3080/chat/GvyZRxldH1AD7PDH"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(20000)
    page.goto(WEBAPP_URL, timeout=30000)
    page.wait_for_timeout(2000)

    sel = ".chat-answer-container .markdown-body"
    before = page.locator(sel).count()
    page.locator("textarea").first.fill("Say the word PINEAPPLE and nothing else.")
    page.locator("button[aria-label='Send']").click()
    page.wait_for_function(
        "([sel, n]) => document.querySelectorAll(sel).length > n",
        arg=[sel, before], timeout=30000,
    )
    immediate = page.locator(sel).last.inner_text()
    print("immediate (count-based) read:", repr(immediate))

    page.wait_for_timeout(5000)
    settled = page.locator(sel).last.inner_text()
    print("after 5s more wait:", repr(settled))

    browser.close()
print("DONE")
