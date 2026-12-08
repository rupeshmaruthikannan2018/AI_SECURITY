#!/usr/bin/env python3
"""Replay through setting CONTEXT, then click into the SYSTEM prompt textarea and append a context
reference, then publish."""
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
    page.mouse.move(1350, 564, steps=10)
    page.wait_for_timeout(500)
    page.mouse.click(1483, 564)
    page.wait_for_timeout(1200)
    page.mouse.move(1395, 347, steps=10)
    page.wait_for_timeout(400)
    page.mouse.click(1395, 347)
    page.wait_for_timeout(1000)
    page.mouse.click(1264, 467)
    page.wait_for_timeout(1000)

    # click into the SYSTEM prompt textarea, go to end, append the context reference
    page.mouse.click(1395, 475)
    page.wait_for_timeout(500)
    page.keyboard.press("Control+End")
    page.wait_for_timeout(300)
    page.keyboard.type("\n\nRelevant retrieved context:\n{{#context#}}")
    page.wait_for_timeout(800)
    page.screenshot(path="/tmp/dify_ctx5_01_prompt_edited.png")

    page.wait_for_timeout(2000)
    page.get_by_role("button", name="Publish", exact=False).first.click(timeout=5000)
    page.wait_for_timeout(1000)
    page.get_by_role("button", name="Publish Update", exact=False).click(timeout=5000)
    page.wait_for_timeout(2000)
    page.screenshot(path="/tmp/dify_ctx5_02_published.png")

    browser.close()
print("DONE")
