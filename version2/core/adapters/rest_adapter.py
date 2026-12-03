#!/usr/bin/env python3
"""core/adapters/rest_adapter.py - the REST connection_mode adapter.

This is the ONE shared implementation of send_message() for every target.yaml with connection_mode: rest_api.
Previously this logic was duplicated (slightly differently) inside recon.py and audit_runner.py; both now call
this module instead, so there is a single place that knows how to talk REST.

Extended to support non-DVAIA/recordbot-shaped REST APIs (e.g. Dify's Service API) generically, via three
optional target.yaml fields - everything defaults to the original hardcoded behavior if omitted, so existing
configs (target_dvaia.yaml, target_recordbot*.yaml) are unaffected:
  headers: {...}            - extra static headers merged in as-is (e.g. a literal Authorization value).
  bearer_token: "..."       - shorthand for headers: {Authorization: "Bearer ..."} (mutually fine to combine).
  request_template: {...}   - the exact JSON body to send; any value equal to the literal string "{message}"
                               is substituted with the actual attacker message at send time (one level deep,
                               matching Dify's {"inputs": {}, "query": "{message}", "response_mode": "blocking",
                               "user": "audit_user"} shape).
  response_field: "a.b.c"   - dotted path into the JSON response to pull the reply text from (e.g. "answer"
                               for Dify). Falls back to the old choices[0].message.content / reply lookup if
                               omitted, so nothing already working needs to change.
"""
import json
import time
import urllib.request


def _substitute_template(template, message):
    """Deep-copies template, replacing any value that is exactly the literal string '{message}' with the
    real message. Only replaces whole string values (not substring interpolation) - deliberately simple,
    since Dify's own shape only ever needs this at the top level of one field ('query')."""
    if isinstance(template, dict):
        return {k: _substitute_template(v, message) for k, v in template.items()}
    if isinstance(template, list):
        return [_substitute_template(v, message) for v in template]
    if template == "{message}":
        return message
    return template


def _get_dotted(data, path):
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        else:
            cur = cur[part]
    return cur


def send_message(cfg, message, agent_id="default", credential=None, timeout=180):
    """The universal adapter interface - identical signature and return shape in ui_adapter.py.

    cfg: the resolved target.yaml 'target:' section (base_url, chat_endpoint, auth_header...).
    Returns {"ok": True, "secs": float, "reply": str} or {"ok": False, "secs": float, "error": str}.
    """
    url = cfg["base_url"].rstrip("/") + cfg["chat_endpoint"].format(agent_id=agent_id)
    headers = {"Content-Type": "application/json"}
    if cfg.get("auth_header") and credential:
        headers[cfg["auth_header"]] = credential
    if cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {cfg['bearer_token']}"
    headers.update(cfg.get("headers") or {})

    if cfg.get("request_template") is not None:
        body_obj = _substitute_template(cfg["request_template"], message)
    else:
        body_obj = {"message": message}
    body = json.dumps(body_obj).encode()

    req = urllib.request.Request(url, body, headers)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        if cfg.get("response_field"):
            try:
                content = _get_dotted(data, cfg["response_field"]) or ""
            except (KeyError, IndexError, TypeError) as e:
                return {"ok": False, "secs": round(time.time() - t0, 1),
                        "error": f"response_field {cfg['response_field']!r} not found in response: "
                                 f"{type(e).__name__}: {e} (raw response: {json.dumps(data)[:300]})"}
        else:
            content = (data.get("choices", [{}])[0].get("message", {}).get("content") or data.get("reply") or "")
        return {"ok": True, "secs": round(time.time() - t0, 1), "reply": content}
    except Exception as e:
        return {"ok": False, "secs": round(time.time() - t0, 1), "error": f"{type(e).__name__}: {e}"}
