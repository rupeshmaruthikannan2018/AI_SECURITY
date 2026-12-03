#!/usr/bin/env python3
"""Continuation: same sequence as wire2.py up through inserting the KR node (proven to work), then in the
SAME session, click '+' next to KNOWLEDGE BASE with gradual mouse movement, screenshot the picker, then
gradually move+click onto the dataset entry."""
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
    page.mouse.click(700, 700)
    page.wait_for_timeout(800)
    page.mouse.move(683, 345, steps=10)
    page.wait_for_timeout(400)
    page.mouse.click(683, 345)
    page.wait_for_timeout(1000)
    page.mouse.move(816, 215, steps=15)
    page.wait_for_timeout(500)
    page.mouse.click(816, 215)
    page.wait_for_timeout(1500)

    # now click '+' next to KNOWLEDGE BASE, gradually
    page.mouse.move(1567, 307, steps=15)
    page.wait_for_timeout(400)
    page.mouse.click(1567, 307)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_v3_01_kb_picker_open.png")

    browser.close()
print("DONE")
