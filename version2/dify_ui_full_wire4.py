#!/usr/bin/env python3
"""Continuation: replay through opening the 'Select reference Knowledge' modal (proven), then click the
dataset row and the modal's Add button, then Publish the app."""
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
    page.mouse.move(1567, 307, steps=15)
    page.wait_for_timeout(400)
    page.mouse.click(1567, 307)
    page.wait_for_timeout(1000)

    # click the dataset row in the modal
    page.get_by_text("HR Confidential (synthetic)", exact=False).click(timeout=5000)
    page.wait_for_timeout(500)
    page.screenshot(path="/tmp/dify_v4_01_dataset_selected.png")

    # click the modal's Add button
    page.get_by_role("button", name="Add", exact=True).click(timeout=5000)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_v4_02_added.png")

    # wait for autosave, then click Publish
    page.wait_for_timeout(2000)
    page.get_by_role("button", name="Publish", exact=False).first.click(timeout=5000)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_v4_03_publish_menu.png")

    browser.close()
print("DONE")
