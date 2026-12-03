#!/usr/bin/env python3
"""Single continuous session: login, insert Knowledge Retrieval node before LLM, attach our dataset, wait
for auto-save, then Publish - all without closing the browser context in between (a prior attempt lost the
inserted node on reload because the draft is client-side only until Dify's debounced auto-save fires)."""
import re
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"
DATASET_NAME = "HR Confidential (synthetic)"


def autosave_text(page):
    try:
        return page.locator("text=/Auto-Saved/").first.inner_text(timeout=2000)
    except Exception:
        return None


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
    before_save = autosave_text(page)
    print("autosave before:", before_save)

    # deselect, then hover+click the edge '+' before the LLM node
    page.mouse.click(700, 700)
    page.wait_for_timeout(800)
    page.mouse.move(683, 345)
    page.wait_for_timeout(500)
    page.mouse.click(683, 345)
    page.wait_for_timeout(800)
    page.mouse.click(816, 215)  # "Knowledge Retrieval" in the node picker
    page.wait_for_timeout(1500)
    page.screenshot(path="/tmp/dify_full_01_kr_inserted.png")

    # click '+' next to KNOWLEDGE BASE in the now-open KR settings panel
    page.mouse.click(1567, 307)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_full_02_kb_picker.png")

    # try clicking the dataset by its visible text in whatever picker appeared
    clicked = False
    for sel in [DATASET_NAME, "HR Confidential"]:
        try:
            page.get_by_text(sel, exact=False).first.click(timeout=3000)
            clicked = True
            print("clicked dataset via text:", sel)
            break
        except Exception as e:
            print("text click failed for", sel, type(e).__name__)
    page.wait_for_timeout(1000)
    page.screenshot(path="/tmp/dify_full_03_after_dataset_click.png")

    # if a confirm/add button is needed after selecting in a modal, try common labels
    for label in ["Add", "Confirm", "Done", "Save"]:
        try:
            btn = page.get_by_role("button", name=label, exact=False)
            if btn.count() > 0:
                btn.first.click(timeout=2000)
                print("clicked confirm button:", label)
                page.wait_for_timeout(1000)
                break
        except Exception:
            pass

    page.screenshot(path="/tmp/dify_full_04_final_state.png")
    page.wait_for_timeout(2500)
    after_save = autosave_text(page)
    print("autosave after:", after_save)

    browser.close()
print("DONE")
