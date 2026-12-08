#!/usr/bin/env python3
"""Step 1: log into Dify and navigate to the chatbot app's Orchestrate (workflow) page, screenshot the
result so we can see the real DOM/canvas before scripting further steps blindly."""
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1600, "height": 1000})
    page.goto("http://127.0.0.1:3080/signin", timeout=30000)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_step0_signin.png")

    # Try common Dify sign-in field selectors
    page.fill("input[name='email']", "admin@local.test")
    page.fill("input[name='password']", "<DIFY_ADMIN_PASSWORD>")
    page.wait_for_timeout(300)
    page.screenshot(path="/tmp/dify_step0b_filled.png")
    page.click("button[type='submit']")
    page.wait_for_timeout(3000)
    page.screenshot(path="/tmp/dify_step1_after_login.png")
    print("URL after login:", page.url)

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)
    page.screenshot(path="/tmp/dify_step2_workflow.png")
    print("URL on workflow page:", page.url)

    browser.close()
print("DONE")
