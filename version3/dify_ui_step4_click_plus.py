#!/usr/bin/env python3
"""Step 4: click the '+' insert button on the edge before LLM, screenshot the node-type picker."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(storage_state="/tmp/dify_storage_state.json", viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)
    page.mouse.click(1580, 87)  # close right panel
    page.wait_for_timeout(500)
    page.mouse.move(683, 345)
    page.wait_for_timeout(500)
    page.mouse.click(683, 345)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step7_node_picker.png")
    browser.close()
print("DONE")
