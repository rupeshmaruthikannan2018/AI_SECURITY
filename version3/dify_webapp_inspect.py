#!/usr/bin/env python3
"""Fetch the app's real Web App URL via Studio's Access Point page, then open it and inspect the actual
chat DOM (input, send button, reply container) to replace the placeholder guesses in target_dify.yaml."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(15000)
    page.goto("http://127.0.0.1:3080/signin", timeout=30000)
    page.wait_for_timeout(1000)
    page.fill("input[name='email']", "admin@local.test")
    page.fill("input[name='password']", "<DIFY_ADMIN_PASSWORD>")
    page.click("button[type='submit']")
    page.wait_for_timeout(3000)

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(2000)
    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/access-point", timeout=30000)
    page.wait_for_timeout(2000)
    page.screenshot(path="/tmp/webapp_00_overview.png")

    browser.close()
print("DONE")
