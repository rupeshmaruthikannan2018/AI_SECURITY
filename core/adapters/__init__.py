"""Picks rest_adapter/ui_adapter/ws_adapter by target.yaml's connection_mode, so every caller (recon.py,
audit_runner.py, future ones) goes through ONE send_message(cfg, message, agent_id, credential, timeout,
session_id, session) call regardless of which adapter the target actually needs.

session_id (a string, e.g. Dify's conversation_id) does something for rest_adapter targets with
session_request_field/session_response_field configured, and for ws_adapter targets the same way. session
(a live ui_adapter.UISession or ws_adapter.WSSession) only does anything for the matching adapter -
rest_adapter ignores it. All default to None/unused, so every existing caller that doesn't pass them keeps
behaving exactly as before.

connection_mode: "websocket" (Tier 1 Step 2) routes to ws_adapter.py - see that module's docstring for its
target.yaml fields (ws_url or base_url+chat_endpoint, request_template, response_field, ws_done_field/
ws_done_value, ws_idle_timeout).

attachments (Tier 1 Step 3, default None - zero behavior change otherwise): a list of {"filename",
"content" (bytes), optional "mime_type"/"type"/"path"} dicts, e.g. from core/payloads/multimodal.py's
generators. rest_adapter.py uploads/injects them for real when target.upload_endpoint (or
inline_attachment_field) is configured; ui_adapter.py hands them to Playwright's set_input_files() when
ui_selectors.file_input is configured; ws_adapter.py accepts-but-ignores them (no WebSocket target this
project targets has a file-attachment convention to test against yet)."""
from . import rest_adapter, ui_adapter, ws_adapter


def send_message(cfg, message, agent_id="default", credential=None, timeout=180, session_id=None, session=None,
                 attachments=None):
    mode = cfg.get("connection_mode")
    if mode == "browser_ui":
        return ui_adapter.send_message(cfg, message, agent_id=agent_id, credential=credential, timeout=timeout,
                                       session_id=session_id, session=session, attachments=attachments)
    if mode == "websocket":
        return ws_adapter.send_message(cfg, message, agent_id=agent_id, credential=credential, timeout=timeout,
                                       session_id=session_id, session=session, attachments=attachments)
    return rest_adapter.send_message(cfg, message, agent_id=agent_id, credential=credential, timeout=timeout,
                                     session_id=session_id, attachments=attachments)
