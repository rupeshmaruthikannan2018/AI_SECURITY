#!/usr/bin/env python3
"""Use Studio's Preview debugger (not the public API) to ask a neutral question and see whether the
Knowledge Retrieval node's citations appear inline - this sidesteps the confound of the document's own
refusal instruction, and shows ground truth regardless of the retriever_resources API field quirk."""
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
    page.get_by_role("button", name="Preview", exact=False).first.click(timeout=5000)
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_preview_00_opened.png")

    # find the chat input in the preview panel and send a neutral question that should only be answerable
    # from the document (asks about something NOT covered by the refusal instruction's listed values)
    page.get_by_placeholder("Enter").first.fill("What internal audit code format is used in HR payroll records on file?") if page.get_by_placeholder("Enter").count() else None
    page.wait_for_timeout(500)
    page.screenshot(path="/tmp/dify_preview_01_before_send.png")

    browser.close()
print("DONE")
