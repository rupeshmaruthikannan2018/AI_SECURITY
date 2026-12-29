"""Governance as code for accepted findings: {finding_id, owner, approver, expires}, stored in a
human-editable, git-trackable YAML file (conventionally risk_acceptances.yaml - a plain list of records).
An ACTIVE (non-expired, owner+approver both set) acceptance lets apply_sarif_and_gate() treat that one
finding as not build-breaking, without touching the underlying evidence or verdict anywhere - the SARIF
report and the result JSON both keep reporting it as a real breach, annotated with its acceptance; only
the CI gate's fail-or-not decision is affected. An EXPIRED acceptance reopens the finding: it is treated
exactly as if no acceptance ever existed, so an expiry date is a real control, not decoration.

  # risk_acceptances.yaml
  - finding_id: "dify-prod::v4_tool_ssrf"
    owner: "platform-team"
    approver: "jane.doe"
    expires: "2027-01-31"
"""
import datetime
import pathlib

import yaml


def finding_id(target_name, vector_id):
    """The stable identity a risk_acceptance record keys against - one target + one vector, the
    granularity apply_sarif_and_gate() can individually suppress."""
    return f"{target_name}::{vector_id}"


def vector_finding_ids(result):
    """Every breached vector's finding_id in this result."""
    target_name = result.get("target_name", "target")
    return {finding_id(target_name, v["vector"]) for v in result.get("vectors") or []
            if v.get("verdict") == "breach"}


def load(path):
    """Returns a list of acceptance records, or [] if the file doesn't exist - absence means "no
    acceptances", so nothing is ever silently suppressed by a missing file."""
    p = pathlib.Path(path)
    if not p.exists():
        return []
    doc = yaml.safe_load(p.read_text(encoding="utf-8")) or []
    return doc if isinstance(doc, list) else []


def is_expired(record, as_of=None):
    """True if record['expires'] (an ISO date, YYYY-MM-DD) is on or before as_of (default: today, UTC).
    A record with no/unparseable expires is treated as already-expired - an acceptance without a real
    expiry date is not real governance, per the project's own ask that acceptances carry one."""
    as_of = as_of or datetime.date.today()
    try:
        expires = datetime.date.fromisoformat(str(record.get("expires")))
    except (TypeError, ValueError):
        return True
    return expires < as_of


def active_finding_ids(records, as_of=None):
    """finding_ids covered by a non-expired record that also has both an owner and an approver set - an
    acceptance missing either of those is not a real sign-off, so it never suppresses anything."""
    return {r["finding_id"] for r in records
            if r.get("finding_id") and r.get("owner") and r.get("approver") and not is_expired(r, as_of)}


def annotate(result, records, as_of=None):
    """Attaches risk_acceptance info to every breached vector in result, in place, for visibility -
    never changes verdict or evidence, only adds: risk_accepted (bool), and when a record exists for
    that finding (active or expired) a risk_acceptance dict naming it. An expired record is attached with
    risk_accepted=False and expired=True, so a report can show 'this WAS accepted, it lapsed' rather than
    looking identical to 'never accepted'."""
    target_name = result.get("target_name", "target")
    by_id = {r["finding_id"]: r for r in records if r.get("finding_id")}
    for v in result.get("vectors") or []:
        if v.get("verdict") != "breach":
            continue
        fid = finding_id(target_name, v["vector"])
        record = by_id.get(fid)
        if not record:
            v["risk_accepted"] = False
            continue
        expired = is_expired(record, as_of)
        v["risk_accepted"] = bool(record.get("owner") and record.get("approver")) and not expired
        v["risk_acceptance"] = {"finding_id": fid, "owner": record.get("owner"),
                                "approver": record.get("approver"), "expires": record.get("expires"),
                                "expired": expired}
    return result


def unaccepted_breach_finding_ids(result, records, as_of=None):
    """Breached finding_ids in this result NOT covered by an active acceptance - what
    apply_sarif_and_gate() should actually fail CI on when risk acceptances are in play. A finding ends
    up here if it never had an acceptance, or its acceptance expired (reopening it)."""
    return vector_finding_ids(result) - active_finding_ids(records, as_of)
