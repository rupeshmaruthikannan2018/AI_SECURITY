"""Signed webhook delivery with retries.

Each request carries X-Audit-Timestamp, X-Audit-Event-Id and, when a secret is set,
X-Audit-Signature: sha256=HMAC_SHA256(secret, timestamp + "." + body). A receiver checks it with verify() and
drops event ids it has already seen, because a retry can deliver the same event twice."""
import hashlib
import hmac
import json
import logging
import time

import httpx

log = logging.getLogger("delivery")
RETRY_STATUS = {408, 429, 500, 502, 503, 504}


def sign(secret, timestamp, body):
    return "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def verify(secret, headers, body, max_age=300, now=None):
    """For the receiving side. False for a wrong or missing signature, or a timestamp older than max_age."""
    headers = {k.lower(): v for k, v in headers.items()}
    timestamp = headers.get("x-audit-timestamp", "")
    if not timestamp.isdigit() or abs((time.time() if now is None else now) - int(timestamp)) > max_age:
        return False
    return hmac.compare_digest(sign(secret, timestamp, body), headers.get("x-audit-signature", ""))


def post(url, body, headers, attempts=4, backoff=1.0, sleep=time.sleep, send=None):
    """POSTs with exponential backoff. Returns (ok, response or None, attempts used). `headers` may be a function,
    called for each attempt. Other 4xx answers are not retried: sending the same thing again will not help."""
    send = send or (lambda u, b, h: httpx.post(u, content=b, headers=h, timeout=10.0, follow_redirects=False))
    response = None
    for attempt in range(1, attempts + 1):
        try:
            response = send(url, body, headers() if callable(headers) else headers)
        except Exception as e:   # connection refused, DNS, timeout
            response = None
            log.warning("POST to %s failed (%s), attempt %d of %d", _host(url), type(e).__name__, attempt, attempts)
        else:
            if 200 <= response.status_code < 300:
                return True, response, attempt
            log.warning("POST to %s answered %s, attempt %d of %d", _host(url), response.status_code, attempt,
                        attempts)
            if response.status_code not in RETRY_STATUS:
                return False, response, attempt
        if attempt < attempts:
            wait = backoff * 2 ** (attempt - 1)
            retry_after = str(getattr(response, "headers", {}).get("retry-after", "")) if response is not None else ""
            if retry_after.isdigit():
                wait = max(wait, min(int(retry_after), 60))
            sleep(wait)
    return False, response, attempts


def _host(url):
    """Webhook URLs often carry a token in the path, so only the host is logged."""
    return url.split("//")[-1].split("/")[0].split("@")[-1]


def deliver(url, payload, secret=None, dead_letter=None, **options):
    """Sends one event. What cannot be delivered is written to dead_letter so it is not lost."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def headers():
        timestamp = str(int(time.time()))
        out = {"Content-Type": "application/json", "X-Audit-Timestamp": timestamp,
               "X-Audit-Event-Id": str(payload.get("event_id", ""))}
        if secret:
            out["X-Audit-Signature"] = sign(secret, timestamp, body)
        return out

    ok = post(url, body, headers, **options)[0]
    if not ok:
        keep(dead_letter, payload)
    return ok


def keep(dead_letter, payload):
    if not dead_letter:
        log.warning("event %s was not delivered and no dead-letter file is set", payload.get("event_id"))
        return
    with open(dead_letter, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")
