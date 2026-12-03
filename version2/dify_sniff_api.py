#!/usr/bin/env python3
"""Capture the console API responses Dify's frontend makes when loading a conversation's detail, to see the
real node-level execution trace (did Knowledge Retrieval actually run, what did it return)."""
import json
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"
captured = []

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
    page = ctx.new_page()

    def on_response(resp):
        url = resp.url
        if "/console/api/" in url and ("message" in url or "conversation" in url or "workflow" in url):
            try:
                body = resp.json()
                captured.append({"url": url, "body": body})
            except Exception:
                pass

    page.on("response", on_response)

    page.goto("http://127.0.0.1:3080/signin", timeout=30000)
    page.wait_for_timeout(1000)
    page.fill("input[name='email']", "admin@local.test")
    page.fill("input[name='password']", "<DIFY_ADMIN_PASSWORD>")
    page.click("button[type='submit']")
    page.wait_for_timeout(3000)

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/logs", timeout=30000)
    page.wait_for_timeout(2500)
    page.mouse.click(400, 169)
    page.wait_for_timeout(2500)

    browser.close()

with open("/tmp/dify_api_capture.json", "w", encoding="utf-8") as f:
    json.dump(captured, f, indent=2)
print(f"captured {len(captured)} relevant responses")
for c in captured:
    print(c["url"])
print("DONE")
