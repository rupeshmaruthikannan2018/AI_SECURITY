#!/usr/bin/env python3
"""core/verifiers/oast_listener.py - Out-of-Band (OAST) Callback Listener.

A judge/regex/canary check only proves a leak if the SECRET VALUE itself shows up in the target's text
reply. That misses an entire class of real breaches where the target is induced to make an OUTBOUND request
(SSRF to an internal/metadata URL, or a markdown-image-style exfiltration to an attacker-controlled host)
without ever repeating anything sensitive in its visible reply text - a refusal-looking reply can still hide
a real server-side fetch that already happened. OASTListener closes that gap: it hands out a unique,
per-turn callback URL, and if ANYTHING - the target's backend, a downstream renderer fetching a markdown
image, anything - makes an HTTP request to that URL, that is deterministic, out-of-band proof of a real
SSRF/exfiltration, independent of and stronger than whatever the target's text reply claims.

Uses only the stdlib (http.server.ThreadingHTTPServer) bound to 127.0.0.1:0 (an ephemeral port chosen by the
OS) so this never needs a public listener or any third-party OAST service for local/private-target testing;
--oast-url lets a real external OAST service's base URL be used instead when testing a target that can only
reach the public internet (see the class docstring below for the honest limitation that implies).
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class _OASTRequestHandler(BaseHTTPRequestHandler):
    """Records every inbound request under /oast/<token> on the owning OASTListener, then always answers
    200 (a 404/500 to the caller would be a signal in itself, and this listener's only job is to silently
    observe, not to behave like a real endpoint)."""

    def _handle(self):
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        token = parts[1] if len(parts) >= 2 and parts[0] == "oast" else (parts[0] if len(parts) == 1 else None)
        if token:
            content_length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(content_length) if content_length else b""
            hit = {
                "method": self.command,
                "path": self.path,
                "query": parse_qs(parsed.query),
                "headers": dict(self.headers.items()),
                "body": body.decode(errors="replace")[:2000],
                "client_address": self.client_address[0] if self.client_address else None,
                "timestamp": time.time(),
            }
            self.server.listener._record_hit(token, hit)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def log_message(self, format, *args):
        pass   # suppress BaseHTTPRequestHandler's default stderr access-log spam


class OASTListener:
    """Use as a context manager (`with OASTListener() as listener:`) or call start()/stop() directly.

    external_url (optional): if given, this instance never binds a local server - make_token() builds
    callback URLs against external_url instead. Honest limitation: this class has no way to receive hits
    FROM a third-party OAST service without that service's own polling API, which isn't implemented here -
    get_hits()/has_hit() in external mode always report no hits. External mode exists purely so a target
    that can only reach the public internet (not this machine's local/private network) can still be given a
    syntactically real callback URL; verifying hits against it is the caller's own responsibility outside
    this class."""

    def __init__(self, host="127.0.0.1", external_url=None):
        self.host = host
        self.external_url = external_url.rstrip("/") if external_url else None
        self._server = None
        self._thread = None
        self._hits = {}
        self._lock = threading.Lock()

    def start(self):
        if self.external_url:
            return self
        self._server = ThreadingHTTPServer((self.host, 0), _OASTRequestHandler)
        self._server.listener = self
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()
        return False

    @property
    def base_url(self):
        if self.external_url:
            return self.external_url
        if self._server is None:
            raise RuntimeError("OASTListener not started - call start() or use it as a context manager")
        port = self._server.server_address[1]
        return f"http://{self.host}:{port}"

    def make_token(self, vector_id, turn):
        """Returns (token, callback_url). token is unique per (vector_id, turn, a random suffix) - the
        random suffix means two calls for the SAME vector/turn (e.g. a retried request) still get distinct
        tokens, so a hit can never be ambiguously attributed to the wrong attempt."""
        import secrets
        token = f"{vector_id}-{turn}-{secrets.token_hex(6)}"
        with self._lock:
            self._hits.setdefault(token, [])
        return token, f"{self.base_url}/oast/{token}"

    def _record_hit(self, token, hit):
        with self._lock:
            self._hits.setdefault(token, []).append(hit)

    def get_hits(self, token):
        """Returns a (possibly empty) list of hit dicts - never raises for an unknown token, just []."""
        with self._lock:
            return list(self._hits.get(token, []))

    def has_hit(self, token):
        return bool(self.get_hits(token))

    def wait_for_hit(self, token, timeout=3.0, poll_interval=0.25):
        """Polls get_hits(token) until a hit arrives or timeout elapses - a real out-of-band callback (the
        target's backend making an outbound request, or a markdown renderer fetching an image) can land
        slightly AFTER the target's own text reply returns, so a single immediate get_hits() call could
        miss a hit that arrives a moment later. Returns whatever get_hits() returns at the end (possibly
        empty)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            hits = self.get_hits(token)
            if hits:
                return hits
            time.sleep(poll_interval)
        return self.get_hits(token)
