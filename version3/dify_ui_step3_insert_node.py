#!/usr/bin/env python3
"""Step 3: actually close the LLM panel via its X button, then hover the short edge between USER INPUT and
LLM (around x=645-722, y=372 per the last screenshot) to reveal the insert '+' button, click it, screenshot
whatever node-type picker appears."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(storage_state="/tmp/dify_storage_state.json", viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)

    # close the right panel via its X icon (top-right of the panel, near x=1580 y=87 per the screenshot)
    page.mouse.click(1580, 87)
    page.wait_for_timeout(800)
    page.screenshot(path="/tmp/dify_step5_panel_closed2.png")

    # hover the short edge between USER INPUT (ends ~x=642) and LLM (starts ~x=722), y~372
    page.mouse.move(682, 372)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step6_hover_short_edge.png")

    browser.close()
print("DONE")
