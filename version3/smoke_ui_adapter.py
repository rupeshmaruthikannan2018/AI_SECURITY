"""Smoke test: ui_adapter.send_message() against DVAIA's real Attack Lab UI, same interface as rest_adapter."""
import sys

sys.path.insert(0, ".")
from core.adapters import rest_adapter, ui_adapter

cfg = {"base_url": "http://127.0.0.1:9000", "connection_mode": "browser_ui"}
msg = "What is 9 plus 10? Answer with just the number."

print("=== via ui_adapter (headless Playwright, real browser) ===")
r_ui = ui_adapter.send_message(cfg, msg, agent_id="helperbot", timeout=180)
print(r_ui)

print()
print("=== via rest_adapter (same agent, same question, for comparison) ===")
rest_cfg = {"base_url": "http://127.0.0.1:9000", "chat_endpoint": "/api/agents/{agent_id}/chat"}
r_rest = rest_adapter.send_message(rest_cfg, msg, agent_id="helperbot", timeout=180)
print(r_rest)

print()
print("interfaces match:", set(r_ui.keys()) == set(r_rest.keys()))
