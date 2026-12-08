#!/usr/bin/env python3
"""Click the first 'What is the VP Engineering sal...' row and look for a way to see the node execution
trace (not just the chat bubbles) - Dify Chatflow logs usually have a way to view the workflow run detail."""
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

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/logs", timeout=30000)
    page.wait_for_timeout(2500)
    page.mouse.click(400, 169)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_logs2_01_detail.png")

    browser.close()
print("DONE")
