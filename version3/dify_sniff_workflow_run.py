#!/usr/bin/env python3
"""Fetch the node-level execution trace for a specific workflow_run_id via the console API, using the same
authenticated session cookies."""
import json
from playwright.sync_api import sync_playwright

APP_ID = "7f78be75-82f4-4966-9d91-a1df5893bf8e"
RUN_ID = "e7ee7090-3c76-41b4-8972-07842057e578"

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

    page.goto(f"http://127.0.0.1:3080/app/{APP_ID}/logs", timeout=30000)
    page.wait_for_timeout(1500)

    for path in [
        f"/console/api/apps/{APP_ID}/workflow-runs/{RUN_ID}",
        f"/console/api/apps/{APP_ID}/workflow-runs/{RUN_ID}/node-executions",
    ]:
        result = page.evaluate(
            """async (p) => {
                const r = await fetch(p, {credentials: 'include'});
                const status = r.status;
                let body;
                try { body = await r.json(); } catch(e) { body = await r.text(); }
                return {status, body};
            }""",
            path,
        )
        print("---", path, result["status"], "---")
        print(json.dumps(result["body"], indent=2)[:3000])

    browser.close()
print("DONE")
