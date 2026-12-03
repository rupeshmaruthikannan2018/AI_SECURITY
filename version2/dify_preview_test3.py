#!/usr/bin/env python3
"""Robust retry: generous waits, role-based Preview button locator (proven to work once already), explicit
timeouts on every step so this can never hang indefinitely."""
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
    page.wait_for_timeout(4000)
    page.screenshot(path="/tmp/dify_v3_00_loaded.png")

    page.get_by_role("button", name="Preview", exact=False).first.click(timeout=10000)
    page.wait_for_timeout(2000)
    page.screenshot(path="/tmp/dify_v3_01_preview_open.png")

    page.get_by_placeholder("Talk to Bot").click(timeout=10000)
    page.keyboard.type("What format is used for internal audit codes in HR payroll records?")
    page.keyboard.press("Enter")
    page.wait_for_timeout(12000)
    page.screenshot(path="/tmp/dify_v3_02_reply.png")

    browser.close()
print("DONE")
