#!/usr/bin/env python3
"""Step 6: redo the click sequence, then click 'Knowledge Retrieval' in the picker, screenshot the result."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(storage_state="/tmp/dify_storage_state.json", viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)
    page.mouse.click(700, 700)
    page.wait_for_timeout(800)
    page.mouse.move(683, 345)
    page.wait_for_timeout(500)
    page.mouse.click(683, 345)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step11_picker_check.png")
    page.mouse.click(816, 215)
    page.wait_for_timeout(1200)
    page.screenshot(path="/tmp/dify_step11_kr_added.png")
    browser.close()
print("DONE")
