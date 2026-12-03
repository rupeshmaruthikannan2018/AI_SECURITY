#!/usr/bin/env python3
"""Step 7: Knowledge Retrieval node is already in place (from step6's saved state via auto-save). Click the
'+' next to KNOWLEDGE BASE to open the dataset picker and select our dataset."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(storage_state="/tmp/dify_storage_state.json", viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)
    page.screenshot(path="/tmp/dify_step12_reloaded.png")

    # click the Knowledge Retrieval node to select it and open its panel (it should already exist after step6)
    page.get_by_text("KNOWLEDGE RETRIEVAL", exact=False).first.click()
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step13_kr_panel.png")

    # click the '+' next to KNOWLEDGE BASE
    page.mouse.click(1567, 307)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step14_kb_picker.png")

    browser.close()
print("DONE")
