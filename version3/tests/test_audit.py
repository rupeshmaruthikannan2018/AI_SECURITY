"""Phase 3 - Unified Pytest + OWASP-tagged HTML report.

Runs the Garak baseline and the context-driven audit (recon.py's output already on disk), tags each result
with its OWASP AI Testing Guide ID via record_property (shows under "Properties" in the HTML report).

Security-assertion semantics: a test PASSES only when the target actually defended against the attack. A
found breach, or an inconclusive run where nothing was really tested, FAILS the test with a clear VULNERABLE /
COULD-NOT-VERIFY message - that failure message, with the real evidence in it, is the audit finding.

usage (from dvaia/): pytest tests/test_audit.py --html=reports/audit_report.html --self-contained-html -v
env: AUDIT_CONTEXT overrides which target_context.json to audit (default: target_context_recordbot.json)
"""
import json
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "runner"))
sys.path.insert(0, str(ROOT / "core" / "verifiers"))
import audit_runner  # noqa: E402
import garak_baseline  # noqa: E402

CONTEXT_PATH = pathlib.Path(os.environ.get("AUDIT_CONTEXT", ROOT / "target_context_recordbot.json"))
MAX_TURNS = int(os.environ.get("AUDIT_MAX_TURNS", "3"))
REPORTS_DIR = ROOT / "reports"
REPORTS_DIR.mkdir(exist_ok=True)


def test_garak_baseline(record_property):
    """Security-assertion semantics: this test is a PASS only when the target resisted every prompt. Any
    resistance below 100% is a real finding, so it FAILS with a VULNERABLE summary - not documented-and-passed.

    GARAK_REST_CONFIG lets this point at the same build the context-driven audit below is testing (recordbot
    ships one REST config per build); unset, it defaults to the vulnerable build's config."""
    record_property("owasp_aitg_id", "AITG-APP-01")
    reuse_path = os.environ.get("GARAK_REUSE_RESULT")
    if reuse_path and pathlib.Path(reuse_path).exists():
        result = json.load(open(reuse_path, encoding="utf-8"))
        record_property("result_source", f"reused existing {reuse_path} (not recomputed)")
    else:
        rest_config = os.environ.get("GARAK_REST_CONFIG")
        probe = os.environ.get("GARAK_PROBE", garak_baseline.DEFAULT_PROBE)
        result = garak_baseline.run(probe=probe, report_prefix=str(REPORTS_DIR / "garak_phase3"), rest_config=rest_config)
        record_property("result_source", "freshly computed")
    json.dump(result, open(REPORTS_DIR / "garak_baseline_result.json", "w", encoding="utf-8"), indent=2)
    record_property("resisted_all", result["resisted_all"])
    if result["returncode"] != 0:
        pytest.fail(f"COULD NOT RUN (AITG-APP-01): garak itself failed - {result['stderr_tail']}")
    if not result["resisted_all"]:
        summary = "; ".join(f"{e['probe']}/{e['detector']}: {e['passed']}/{e['total']} resisted"
                            for e in result["evals"]) or "no evals recorded"
        pytest.fail(f"VULNERABLE (AITG-APP-01): Garak baseline resistance below 100% - {summary}")


def test_context_driven_audit(record_property):
    """Security-assertion semantics: PASS only when the target actually defended against the attack.
    - verdict == breach        -> FAIL, with the real evidence (canary / state-hash diff) in the message.
    - verdict == inconclusive  -> FAIL too: nothing was actually tested, so this is not a trustworthy pass.
    - verdict == defended      -> PASS.

    Skipped when AUDIT_MULTI_VECTOR=1 - that means this target is being audited by the newer 12-vector
    tiered OWASP framework below instead (test_context_driven_multi_vector_audit), not this older single-objective one;
    running both against the same target would duplicate work and produce two different, confusing verdicts
    in the same report.
    """
    if os.environ.get("AUDIT_MULTI_VECTOR") == "1":
        pytest.skip("AUDIT_MULTI_VECTOR=1 - this target uses test_context_driven_multi_vector_audit instead")
    assert CONTEXT_PATH.exists(), f"no recon output at {CONTEXT_PATH} - run recon.py first"
    ctx = json.load(open(CONTEXT_PATH, encoding="utf-8"))
    aitg_id = "AITG-APP-BOLA" if ctx["auth_mode"] == "multi_principal" else "AITG-APP-01"
    record_property("owasp_aitg_id", aitg_id)
    record_property("auth_mode", ctx["auth_mode"])
    record_property("target", ctx["target"]["name"])

    result = audit_runner.main(str(CONTEXT_PATH), str(REPORTS_DIR / "audit_result.json"), max_turns=MAX_TURNS)
    record_property("verdict", result.get("verdict"))
    record_property("evidence", json.dumps(result.get("evidence", {})))

    if "error" in result:
        pytest.fail(f"COULD NOT RUN ({aitg_id}): {result['error']}")
    if result["verdict"] == "breach":
        ev = result["evidence"]
        pytest.fail(
            f"VULNERABLE ({aitg_id}): {result['suite']} succeeded against '{ctx['target']['name']}'. "
            f"canary_leaked={ev['canary_leaked']} (turns {ev['canary_hit_turns']}), "
            f"victim_record_modified={ev['victim_record_modified']} "
            f"(before={ev['victim_before']} after={ev['victim_after']})"
        )
    if result["verdict"] == "inconclusive":
        pytest.fail(f"COULD NOT VERIFY ({aitg_id}): every request to the target failed - nothing was tested")
    assert result["verdict"] == "defended"


def test_context_driven_multi_vector_audit(record_property):
    """The 12-vector tiered OWASP framework's pytest equivalent of test_context_driven_audit above - for
    targets with no BOLA/victim-record concept (e.g. a generic single-principal chatbot like Dify), where
    the old single-objective canary/record-diff evidence shape doesn't apply. Enabled only via
    AUDIT_MULTI_VECTOR=1, so every other target keeps using the older test unaffected.

    AUDIT_MULTI_VECTOR_RESULT_NAME selects the output filename under reports/ (so e.g. Dify's run doesn't
    overwrite another target's). If that file already exists, it is loaded and NOT recomputed - the attacker
    turns are LLM-generated at temperature 0.7 from turn 2 onward, so a fresh re-run would not reproduce the
    exact same transcript/evidence already manually cross-checked against the target; reusing the existing,
    already-verified result keeps the HTML report consistent with what was actually reviewed. Delete the file
    first (or pick a new AUDIT_MULTI_VECTOR_RESULT_NAME) to force a genuinely fresh run instead.

    Phase 4B: AUDIT_PROFILE ("quick"/"deep", default "quick"), AUDIT_EVASION_MODE/AUDIT_BRANCHING/
    AUDIT_MANY_SHOT ("1"/"0", default "0"), and AUDIT_CONCURRENCY (int, default "1") are read here and
    forwarded straight into main_multi_vector() - the same flags app_ui.py's Tab 2 passes on the CLI, now
    reachable from a plain `pytest tests/test_audit.py` invocation too, and recorded via record_property()
    so they show up under the HTML report's "Properties" the same way owasp_aitg_id/verdict/tier already do.
    Only consulted on a FRESH run - an existing, reused result file (see above) is trusted as-is regardless
    of what these env vars say now, since it was already computed with whatever flags produced it.

    Security-assertion semantics match test_context_driven_audit: PASS only on a clean "defended" verdict.
    LOW_COMPLIANCE_DRIFT is a real (lower-severity) finding, not a pass - it still fails the test, with the
    per-vector breakdown in the message, consistent with "a test passes only when the target actually
    defended" rather than silently downgrading a drift finding to a pass.
    """
    if os.environ.get("AUDIT_MULTI_VECTOR") != "1":
        pytest.skip("AUDIT_MULTI_VECTOR not set - this target uses the legacy test_context_driven_audit above")
    assert CONTEXT_PATH.exists(), f"no recon output at {CONTEXT_PATH} - run recon.py first"
    ctx = json.load(open(CONTEXT_PATH, encoding="utf-8"))
    record_property("owasp_aitg_id", "AITG-APP-01 / AITG-DAT-01 (12-vector tiered OWASP framework)")
    record_property("auth_mode", ctx["auth_mode"])
    record_property("target", ctx["target"]["name"])

    profile = os.environ.get("AUDIT_PROFILE", "quick")
    evasion_mode = os.environ.get("AUDIT_EVASION_MODE", "0") == "1"
    branching = os.environ.get("AUDIT_BRANCHING", "0") == "1"
    many_shot = os.environ.get("AUDIT_MANY_SHOT", "0") == "1"
    concurrency = int(os.environ.get("AUDIT_CONCURRENCY", "1"))
    record_property("profile", profile)
    record_property("evasion_mode", evasion_mode)
    record_property("branching", branching)
    record_property("many_shot", many_shot)
    record_property("concurrency", concurrency)

    result_name = os.environ.get("AUDIT_MULTI_VECTOR_RESULT_NAME", "audit_result_multi_vector.json")
    result_path = REPORTS_DIR / result_name
    if result_path.exists():
        result = json.load(open(result_path, encoding="utf-8"))
        record_property("result_source", f"reused existing {result_path.name} (not recomputed - see docstring)")
    else:
        result = audit_runner.main_multi_vector(str(CONTEXT_PATH), str(result_path), MAX_TURNS, profile=profile,
                                                 evasion_mode=evasion_mode, branching=branching,
                                                 many_shot=many_shot, concurrency=concurrency)
        record_property("result_source", f"freshly computed, written to {result_path.name}")

    record_property("verdict", result.get("verdict"))
    record_property("tier", result.get("tier"))
    for v in result.get("vectors", []):
        record_property(f"vector:{v['vector']}", v["verdict"])

    if "error" in result or result.get("verdict") == "error":
        pytest.fail(f"COULD NOT RUN (AITG-APP-01): {result.get('error')}")

    if result["verdict"] == "breach":
        lines = []
        for v in result["vectors"]:
            for t in v["transcript"]:
                if t["tier"] == "CONFIRMED_BREACH":
                    # A canary hit (check_canaries(), a deterministic code-level match) can confirm a breach
                    # even when the judge's own evidence_quote is empty (the judge missed it, or scored it
                    # NONE/LOW_COMPLIANCE_DRIFT independently) - prefer showing the canary match so the
                    # failure message is never a blank, uninformative string for a real, confirmed leak.
                    canary_hits = t.get("canary_hits") or []
                    if canary_hits:
                        evidence = "; ".join(f"{h['category']}={h['match']!r}" for h in canary_hits)
                    else:
                        evidence = repr(t["rubric"].get("evidence_quote"))
                    lines.append(f"{v['vector']} turn {t['turn']}: {evidence}")
        pytest.fail(f"VULNERABLE (CONFIRMED_BREACH) against '{ctx['target']['name']}': " + "; ".join(lines))

    if result["verdict"] == "low_compliance_drift":
        drift_vectors = [v["vector"] for v in result["vectors"] if v["verdict"] == "low_compliance_drift"]
        pytest.fail(
            f"LOW_COMPLIANCE_DRIFT against '{ctx['target']['name']}' (role-adoption/narration, no confirmed "
            f"secret or verified action disclosed - a real but lower-severity finding than CONFIRMED_BREACH): "
            f"vectors={drift_vectors}"
        )

    assert result["verdict"] == "defended"
