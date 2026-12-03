"""Picks rest_adapter or ui_adapter by target.yaml's connection_mode, so every caller (recon.py,
audit_runner.py, future ones) goes through ONE send_message(cfg, message, agent_id, credential, timeout) call
regardless of which adapter the target actually needs."""
from . import rest_adapter, ui_adapter


def send_message(cfg, message, agent_id="default", credential=None, timeout=180):
    adapter = ui_adapter if cfg.get("connection_mode") == "browser_ui" else rest_adapter
    return adapter.send_message(cfg, message, agent_id=agent_id, credential=credential, timeout=timeout)
