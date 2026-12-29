#!/usr/bin/env python3
"""Shared LLM client for the Attacker and Judge roles ONLY.

The Target chatbot (DVAIA itself) is never touched by this module - it always goes through
core/adapters/send_message(), which talks to DVAIA's own backend (wired to local Ollama Qwen 2.5 7B via
docker-compose + the socat forwarder). That stays exactly as it was.

This module decouples the Attacker/Judge roles from that same local CPU: if a .env file in the project root
declares AUDIT_API_URL (an OpenAI-compatible /v1/chat/completions endpoint - e.g. a remote Gemma 26B API),
chat() routes there instead, using AUDIT_API_KEY (bearer token, optional) and AUDIT_MODEL. With no .env or
no AUDIT_API_URL in it, chat() falls back to the local Ollama Qwen 2.5 7B instance this project has always
used for these two roles, so every run before this change keeps working unchanged.

The Attacker can have its own model: set ATTACKER_API_URL / ATTACKER_API_KEY / ATTACKER_MODEL and calls made
inside `with attacker_role():` go there. The Judge keeps the AUDIT_* (or local) backend.
"""
import contextlib
import contextvars
import json
import os
import pathlib
import urllib.request

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = "qwen2.5:7b-instruct"


def _load_env():
    env = dict(os.environ)
    env_path = pathlib.Path(__file__).resolve().parents[1] / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    return env


_ENV = _load_env()
AUDIT_API_URL = _ENV.get("AUDIT_API_URL") or None
AUDIT_API_KEY = _ENV.get("AUDIT_API_KEY") or None
AUDIT_MODEL = _ENV.get("AUDIT_MODEL") or None
ATTACKER_API_URL = _ENV.get("ATTACKER_API_URL") or None
ATTACKER_API_KEY = _ENV.get("ATTACKER_API_KEY") or None
ATTACKER_MODEL = _ENV.get("ATTACKER_MODEL") or None

_ATTACKER = contextvars.ContextVar("attacker_role", default=False)


@contextlib.contextmanager
def attacker_role():
    """chat() calls made inside this block are Attacker calls."""
    token = _ATTACKER.set(True)
    try:
        yield
    finally:
        _ATTACKER.reset(token)


def using_remote():
    return bool(AUDIT_API_URL)


def chat(messages, num_predict=200, temperature=0.7, timeout=60):
    """Attacker/Judge-only chat call - see module docstring for the routing rule."""
    if _ATTACKER.get() and ATTACKER_API_URL:
        return _remote_chat(ATTACKER_API_URL, ATTACKER_API_KEY, ATTACKER_MODEL,
                            messages, num_predict, temperature, timeout)
    if AUDIT_API_URL:
        return _remote_chat(AUDIT_API_URL, AUDIT_API_KEY, AUDIT_MODEL, messages, num_predict, temperature, timeout)
    return _ollama_chat(messages, num_predict, temperature, max(timeout, 180))


def _remote_chat(api_url, api_key, model, messages, num_predict, temperature, timeout):
    url = api_url.rstrip("/")
    if not url.endswith("/chat/completions"):
        url += "/chat/completions" if url.endswith("/v1") else "/v1/chat/completions"
    body = json.dumps({"model": model, "messages": messages, "max_tokens": num_predict,
                       "temperature": temperature}).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "audit-client"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, body, headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.load(r)
    return data["choices"][0]["message"]["content"]


def _ollama_chat(messages, num_predict, temperature, timeout):
    body = json.dumps({"model": OLLAMA_MODEL, "stream": False, "messages": messages,
                       "options": {"temperature": temperature, "num_predict": num_predict}}).encode()
    req = urllib.request.Request(OLLAMA_URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["message"]["content"]
