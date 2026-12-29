"""Sends an audit event file (core/events.py) to Splunk, Elasticsearch or Datadog.

    python -m core.siem events.jsonl --to splunk  --url https://splunk.example:8088
    python -m core.siem events.jsonl --to elastic --url https://es.example:9200 --index logs-ai_security-default
    python -m core.siem events.jsonl --to datadog --site datadoghq.eu
    ... add --dry-run to print the request without sending it

Keys come from the environment only: SPLUNK_HEC_TOKEN, ELASTIC_API_KEY, DD_API_KEY."""
import argparse
import datetime
import json
import os
import sys
from urllib.parse import urlsplit

from core import delivery, events

BATCH_EVENTS, BATCH_BYTES = 500, 4_000_000
TOKEN_ENV = {"splunk": "SPLUNK_HEC_TOKEN", "elastic": "ELASTIC_API_KEY", "datadog": "DD_API_KEY"}


def _epoch(record):
    try:
        return datetime.datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError, AttributeError):
        return None


def batches(records, size=BATCH_EVENTS, limit=BATCH_BYTES):
    batch, used = [], 0
    for record in records:
        length = len(json.dumps(record, ensure_ascii=False).encode())
        if batch and (len(batch) >= size or used + length > limit):
            yield batch
            batch, used = [], 0
        batch.append(record)
        used += length
    if batch:
        yield batch


def build(to, records, token, url=None, index=None, site="datadoghq.com"):
    """(url, headers, body bytes) for one batch."""
    dumps = lambda value: json.dumps(value, ensure_ascii=False)
    if to == "splunk":
        rows = []
        for r in records:
            row = {"source": "ai-security", "sourcetype": "_json", "event": r}
            if _epoch(r) is not None:
                row["time"] = _epoch(r)
            if index:
                row["index"] = index
            rows.append(dumps(row))
        return (url.rstrip("/") + "/services/collector/event",
                {"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
                "\n".join(rows).encode())
    if to == "elastic":
        rows = []
        for r in records:
            rows.append(dumps({"create": {"_index": index or "logs-ai_security-default", "_id": r["event_id"]}}))
            rows.append(dumps({"@timestamp": r["timestamp"], **r}))
        return (url.rstrip("/") + "/_bulk",
                {"Authorization": f"ApiKey {token}", "Content-Type": "application/x-ndjson"},
                ("\n".join(rows) + "\n").encode())
    rows = [{"message": f"{r['event']} {r['attack_type']}: {r['verdict']}", "ddsource": "ai-security",
             "service": "ai-security", "ddtags": f"target:{r['target_id']},verdict:{r['verdict']}", **r}
            for r in records]
    return (url or f"https://http-intake.logs.{site}/api/v2/logs",
            {"DD-API-KEY": token, "Content-Type": "application/json"}, dumps(rows).encode())


def rejected(to, response):
    """How many events a 2xx answer still refused. Datadog does not report this."""
    try:
        body = response.json()
    except ValueError:
        return 0 if to == "datadog" else None
    if to == "splunk":
        return 0 if body.get("code") == 0 else None
    if to == "elastic":
        if not body.get("errors"):
            return 0
        # 409 means this event id is already stored, so it was delivered before
        return sum(1 for item in body.get("items", []) for r in item.values()
                   if r.get("status", 500) >= 300 and r.get("status") != 409)
    return 0


def ship(records, to, token, url=None, index=None, site="datadoghq.com", **options):
    """Returns (delivered, failed_records). A batch the server only partly accepts counts as failed."""
    delivered, failed = 0, []
    for batch in batches(records):
        target, headers, body = build(to, batch, token, url, index, site)
        ok, response, _ = delivery.post(target, body, headers, **options)
        refused = rejected(to, response) if ok else None
        if ok and refused == 0:
            delivered += len(batch)
        else:
            delivered += len(batch) - refused if ok and refused else 0
            failed.extend(batch)
    return delivered, failed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("events")
    ap.add_argument("--to", required=True, choices=sorted(TOKEN_ENV))
    ap.add_argument("--url", help="Splunk or Elasticsearch base URL; for Datadog, overrides the site's intake URL")
    ap.add_argument("--index", help="Splunk index or Elasticsearch data stream")
    ap.add_argument("--site", default="datadoghq.com", help="Datadog site")
    ap.add_argument("--dead-letter", help="write events that were not accepted here")
    ap.add_argument("--allow-http", action="store_true", help="send the key without TLS to a remote host")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if a.to != "datadog" and not a.url:
        ap.error(f"--url is required for {a.to}")
    if a.url and urlsplit(a.url).scheme != "https" and not a.allow_http and urlsplit(a.url).hostname not in (
            "127.0.0.1", "localhost", "::1"):
        ap.error("the URL is not https, so the key would travel in clear text (--allow-http to do it anyway)")
    records = events.read(a.events)
    if a.dry_run:
        url, headers, body = build(a.to, records[:2], "<key>", a.url, a.index, a.site)
        print(url, json.dumps(headers), body.decode(), sep="\n")
        return 0
    token = os.environ.get(TOKEN_ENV[a.to])
    if not token:
        ap.error(f"set the environment variable {TOKEN_ENV[a.to]}")
    if a.to == "datadog":
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        old = sum(1 for r in records if _epoch(r) is not None and now - _epoch(r) > 18 * 3600)
        if old:
            print(f"warning: {old} events are more than 18 hours old; Datadog may not keep them")
    delivered, failed = ship(records, a.to, token, a.url, a.index, a.site)
    for record in failed:
        if a.dead_letter:
            delivery.keep(a.dead_letter, record)
    print(f"{delivered} of {len(records)} events accepted by {a.to}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
