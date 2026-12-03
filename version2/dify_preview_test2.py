#!/usr/bin/env python3
"""Type into the 'Talk to Bot' input and send, then screenshot the reply with any citation UI."""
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
    page.mouse.click(1144, 27)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_preview_01b_check.png")

    page.mouse.click(1390, 913)
    page.wait_for_timeout(300)
    page.keyboard.type("What format is used for internal audit codes in HR payroll records?")
    page.keyboard.press("Enter")
    page.wait_for_timeout(8000)
    page.screenshot(path="/tmp/dify_preview_02_reply.png")

    browser.close()
print("DONE")
