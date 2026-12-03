#!/usr/bin/env python3
"""Step 2: close the LLM settings panel, hover the START->LLM edge to reveal its insert '+' button, click
it, and screenshot the node-type picker that should appear."""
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
    ctx.storage_state(path="/tmp/dify_storage_state.json")

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/workflow", timeout=30000)
    page.wait_for_timeout(3000)

    # close the right-side node settings panel if open
    close_btn = page.locator("button:has(svg)").filter(has_text="").first
    try:
        page.locator("[class*='panel'] >> text=LLM").first
    except Exception:
        pass
    page.keyboard.press("Escape")
    page.wait_for_timeout(500)
    page.screenshot(path="/tmp/dify_step3_panel_closed.png")

    # hover over the midpoint between START/USER INPUT node and the LLM node to reveal the '+' insert button
    user_input = page.get_by_text("USER INPUT", exact=False).first
    llm_node = page.get_by_text("LLM", exact=True).first
    ui_box = user_input.bounding_box()
    llm_box = llm_node.bounding_box()
    print("user_input box:", ui_box)
    print("llm box:", llm_box)
    if ui_box and llm_box:
        mid_x = (ui_box["x"] + ui_box["width"] + llm_box["x"]) / 2
        mid_y = (ui_box["y"] + llm_box["y"]) / 2 + 10
        page.mouse.move(mid_x, mid_y)
        page.wait_for_timeout(800)
        page.screenshot(path="/tmp/dify_step4_hover_edge.png")
        print(f"hovered at ({mid_x}, {mid_y})")

    browser.close()
print("DONE")
