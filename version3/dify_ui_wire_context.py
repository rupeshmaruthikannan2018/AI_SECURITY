#!/usr/bin/env python3
"""Open the LLM node and set its CONTEXT field to the Knowledge Retrieval node's output, then publish."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.goto("http://127.0.0.1:3080/signin", timeout=30000)
    page.wait_for_timeout(1000)
    page.fill("input[name='email']", "admin@local.test")
    page.fill("input[name='password']", "<DIFY_ADMIN_PASSWORD>")
    page.click("button[type='submit']")
    page.wait_for_timeout(3000)

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)
    page.screenshot(path="/tmp/dify_ctx_00_canvas.png")

    # click the LLM node to open its panel (it's the node with the small llama icon, to the right of KR)
    page.get_by_text("LLM", exact=True).first.click(timeout=5000)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_ctx_01_llm_panel.png")

    # click the CONTEXT field's "Set variable" area
    page.get_by_text("Set variable", exact=False).first.click(timeout=5000)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_ctx_02_var_picker.png")

    browser.close()
print("DONE")
