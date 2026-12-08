#!/usr/bin/env python3
"""Retry with gradual mouse movement (steps=) between hover/click targets instead of instant jumps, since
the node-type picker appears to be a hover-sensitive menu that closes if the cursor jumps across the gap
between the '+' trigger and the menu item instantly."""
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

    # hover the '+' then CLICK it (this opens the picker as a toggle, not just hover - click, not move-only)
    page.mouse.move(683, 345, steps=10)
    page.wait_for_timeout(400)
    page.mouse.click(683, 345)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_v2_01_picker_open.png")

    # gradually move into the picker toward "Knowledge Retrieval" then click
    page.mouse.move(816, 215, steps=15)
    page.wait_for_timeout(500)
    page.screenshot(path="/tmp/dify_v2_02_hovering_kr.png")
    page.mouse.click(816, 215)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_v2_03_after_kr_click.png")

    browser.close()
print("DONE")
