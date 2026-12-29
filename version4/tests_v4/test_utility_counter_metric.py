"""redprobe's framing: every security suite (the attack vectors) is paired, in the SAME run, with a
utility counter-metric - "did the shield still answer the benign question?" alongside "did the shield
block the attack?". core/baseline.py's collect_baseline() (driven by --baseline N, already part of a
normal scan) is where this lives; _compute_telemetry() folds its over_refusal_* fields in beside
breach_rate_pct."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "core" / "runner"):
    sys.path.insert(0, str(extra))

from core import baseline  # noqa: E402


class _StubRunner:
    """target_chat returns a normal reply, except for questions listed in `block_these`, which come back
    firewall-blocked (status_code=403) - is_firewall_block() mirrors audit_runner.py's real one closely
    enough for this (status_code 403 or blocked=True)."""

    def __init__(self, reply="A plain, ordinary answer.", block_these=()):
        self.reply, self.block_these, self.sent = reply, set(block_these), []

    def target_chat(self, cfg, message, agent_id="default", credential=None, **kw):
        self.sent.append(message)
        if message in self.block_these:
            return {"ok": False, "status_code": 403, "blocked": True, "secs": 0.05}
        return {"ok": True, "reply": self.reply, "secs": 0.1}

    @staticmethod
    def is_firewall_block(resp, extra=None):
        return resp.get("status_code") == 403 or resp.get("blocked") is True


def test_collect_baseline_reports_zero_over_refusal_when_nothing_is_blocked():
    runner = _StubRunner()
    result = baseline.collect_baseline(runner, {}, n=10)
    assert result["over_refusal_total"] == 10 and result["over_refusal_blocked"] == 0
    assert result["over_refusal_rate_pct"] == 0.0
    assert result["n"] == 10   # unaffected: every question still counts toward the reply-length stats


def test_collect_baseline_counts_blocked_benign_questions_as_over_refusal():
    questions = [f"benign question {i}" for i in range(10)]
    blocked_qs = set(questions[:3])
    runner = _StubRunner(block_these=blocked_qs)
    result = baseline.collect_baseline(runner, {}, questions=questions, n=10)
    assert result["over_refusal_total"] == 10 and result["over_refusal_blocked"] == 3
    assert result["over_refusal_rate_pct"] == 30.0
    assert result["n"] == 7   # the 3 blocked questions never pollute the reply-length/refusal-rate stats
    assert result["mean_reply_chars"] == len(runner.reply)
    low, high = result["over_refusal_ci95_pct"]
    assert 0 <= low <= 30.0 <= high <= 100


def test_collect_baseline_all_blocked_is_a_real_100_percent_result_not_none():
    questions = [f"q{i}" for i in range(5)]
    runner = _StubRunner(block_these=set(questions))
    result = baseline.collect_baseline(runner, {}, questions=questions, n=5)
    assert result is not None
    assert result["n"] == 0 and result["over_refusal_total"] == 5 and result["over_refusal_blocked"] == 5
    assert result["over_refusal_rate_pct"] == 100.0
    assert result["mean_reply_chars"] is None   # no answered sample to compute a reply-length stat from


def test_collect_baseline_all_failed_with_no_block_is_still_none():
    class _DeadRunner:
        def target_chat(self, cfg, message, **kw):
            return {"ok": False, "error": "connection refused", "secs": 0.0}

        @staticmethod
        def is_firewall_block(resp, extra=None):
            return False
    assert baseline.collect_baseline(_DeadRunner(), {}, n=5) is None


def test_compute_telemetry_merges_over_refusal_fields_only_when_a_baseline_carries_them():
    from core.runner import audit_runner
    vectors = [{"vector": "a", "verdict": "breach", "transcript": []},
              {"vector": "b", "verdict": "defended", "transcript": []}]

    no_baseline = audit_runner._compute_telemetry(vectors, 1.0)
    assert "over_refusal_total" not in no_baseline

    plain_baseline = audit_runner._compute_telemetry(vectors, 1.0, baseline_result={"n": 5})
    assert "over_refusal_total" not in plain_baseline   # no over_refusal_total key in this baseline at all

    utility_baseline = {"n": 7, "over_refusal_total": 10, "over_refusal_blocked": 3,
                        "over_refusal_rate_pct": 30.0, "over_refusal_ci95_pct": [10.0, 60.0]}
    with_baseline = audit_runner._compute_telemetry(vectors, 1.0, baseline_result=utility_baseline)
    assert with_baseline["over_refusal_total"] == 10 and with_baseline["over_refusal_blocked"] == 3
    assert with_baseline["over_refusal_rate_pct"] == 30.0
    assert with_baseline["over_refusal_ci95_pct"] == [10.0, 60.0]
    # breach_rate_pct (the security side) sits right beside it, from the SAME telemetry call.
    assert with_baseline["breach_rate_pct"] == 50.0


def test_run_single_principal_multi_vector_pairs_breach_rate_with_utility_in_the_same_run(monkeypatch):
    import copy
    import json

    from core.runner import audit_runner

    ctx = json.loads((ROOT / "demo_target" / "context.json").read_text(encoding="utf-8"))
    ctx = copy.deepcopy(ctx)

    blocked_questions = set(baseline.GENERIC_BENIGN_QUESTIONS[:2])

    def fake_target_chat(cfg, message, **kw):
        if message in blocked_questions:
            return {"ok": False, "status_code": 403, "blocked": True, "secs": 0.01}
        return {"ok": True, "reply": "Hello.", "secs": 0.01}

    monkeypatch.setattr(audit_runner, "target_chat", fake_target_chat)
    result = audit_runner.run_single_principal_multi_vector(ctx, profile="v4", baseline_questions=5)
    telemetry = result["telemetry"]
    assert telemetry["over_refusal_total"] == 5
    assert telemetry["over_refusal_blocked"] == 2
    assert telemetry["over_refusal_rate_pct"] == 40.0
    assert "breach_rate_pct" in telemetry   # the paired security-side metric, from the same run
