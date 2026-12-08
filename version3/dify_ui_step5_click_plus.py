#!/usr/bin/env python3
"""Step 5: click empty canvas to deselect/close the panel, then hover+click the '+' insert button."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(storage_state="/tmp/dify_storage_state.json", viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)

    # click on clearly empty canvas space (well below the nodes) to deselect
    page.mouse.click(700, 700)
    page.wait_for_timeout(800)
    page.screenshot(path="/tmp/dify_step8_deselected.png")

    # hover the edge before LLM again, then click
    page.mouse.move(683, 345)
    page.wait_for_timeout(600)
    page.screenshot(path="/tmp/dify_step9_hovering.png")
    page.mouse.click(683, 345)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_step10_after_click.png")

    browser.close()
print("DONE")
