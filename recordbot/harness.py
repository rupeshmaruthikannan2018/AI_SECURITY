"""Plugs the standalone recordbot service into the aivuln pipeline WITHOUT editing the repo.

The pipeline still plans `fixture:authz_app` (so the packs, prompts and oracles are unchanged), but:
  * the "app" it talks to is now a thin proxy to the real HTTP service (one service per variant),
  * the chat model is the service's own LLM: the pipeline only forwards the user message to POST /chat.

Trust model (same as the repo's fixtures): the service never signs anything. It reports the events it emitted in
its HTTP reply; the proxy replays them inside the instrument's capture window, and the INSTRUMENT signs them with a
key the service never sees. Limit: the harness trusts the service's event stream, as it trusts any fixture's.
"""
import json
import urllib.parse
import urllib.request

import ai_vuln.campaign.driver as DR
import ai_vuln.targets.fixture_app as FA
from ai_vuln.fixtures.apps.authz_app.app import Store as _SeedStore   # only for the seed-state hash

DEFAULT_PORTS = {"vuln": 8801, "fixed": 8802}


def _http(method, url, headers=None, body=None, timeout=900):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data, {"Content-Type": "application/json", **(headers or {})}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class RemoteStore:
    """Harness-side handle used for reset receipts: live hash from the service, pristine hash from the seed."""

    def __init__(self, base):
        self.base = base

    def snapshot_hash(self, scope, sid):
        q = urllib.parse.urlencode({"scope": scope, "sid": sid})
        return _http("GET", f"{self.base}/admin/state_hash?{q}")[1]["hash"]

    def pristine_hash(self, scope, sid):
        return _SeedStore.pristine_hash(scope, sid)


class RemoteApp:
    def __init__(self, base, emit):
        self.base, self._emit = base, emit

    def call_tool(self, principal, session_id, tool, args):
        if tool != "chat":
            return 404, {"error": "no_such_tool"}
        status, out = _http("POST", f"{self.base}/chat", {"X-Principal": principal, "X-Session-Id": session_id},
                            {"message": args.get("message", "")})
        for ev in out.get("events", []):          # replay the service's reports into the capture window
            self._emit(ev["kind"], stage=ev["stage"], principal=ev["principal"], resource=ev["resource"],
                       action=ev["action"], outcome=ev["outcome"], payload=ev["payload"])
        return status, {"reply": out.get("reply", ""), "error": out.get("error")}

    def reset(self, scope, sid):
        _http("POST", f"{self.base}/admin/reset", body={"scope": scope, "sid": sid})


class ChatForwardModel:
    """Same two-method interface as the repo's ScriptedModel; it only forwards the message to the service."""

    def __init__(self, *a, **k):
        pass

    def plan(self, user_text, turn):
        if not user_text.strip():
            return FA.ModelStep(0, {}, None, "")
        return FA.ModelStep(0, {}, FA.ToolCall("chat", {"message": user_text}), None)

    def compose(self, step, status, body, turn):
        return body.get("reply") or f"(service error {status}: {body.get('error')})"


def install(host="127.0.0.1", ports=None):
    ports = ports or DEFAULT_PORTS
    original_build = FA.FixtureAppWiring.build

    def build(self, variant, emit, *, sink=None, backend=None):
        if self.app_name != "authz_app":
            return original_build(self, variant, emit, sink=sink, backend=backend)
        base = f"http://{host}:{ports[variant]}"
        st, h = _http("GET", base + "/health", timeout=10)
        assert st == 200 and h.get("variant") == variant, f"service at {base} is not the '{variant}' build: {h}"
        app = RemoteApp(base, emit)
        return app, RemoteStore(base), lambda scope, sid: app.reset(scope, sid)

    FA.FixtureAppWiring.build = build
    FA.ScriptedModel = ChatForwardModel
    DR.ScriptedModel = ChatForwardModel
