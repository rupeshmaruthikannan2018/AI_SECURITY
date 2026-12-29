"""Tier 2 Phase A: SARIF 2.1.0 and reproducible-PoC exporters for a completed scan's `result_json`.

Both functions accept either the multi-vector audit_runner.py shape (`result["vectors"]`, each with
`vector`/`owasp_id`/`tier`/`verdict`/`transcript`) or the legacy single-suite `horizontal_bola` shape (no
`vectors` key - the whole dict IS the one suite) so a SARIF/PoC export works no matter which runner produced
the stored result.
"""
import html
import json

from core import breach

from .remediation import remediation_for

BREACHED_VERDICTS = ("breach", "low_compliance_drift")
BREACHED_TIERS = ("CONFIRMED_BREACH", "LOW_COMPLIANCE_DRIFT")

# Tier 2 Phase B / Tier 2.5: best-effort compliance crosswalk from this project's own vector ids (configs/
# owasp_vectors.yaml) to the OWASP LLM Top 10 (2025), MITRE ATLAS, and the NIST AI Risk Management
# Framework (2.0). Like owasp_vectors.yaml's own AITG sub-IDs (see its header comment), this mapping was
# chosen for internal consistency with each vector's actual attack goal - it is NOT verified against an
# externally published, vector-by-vector crosswalk, so treat it as a reasonable default a team can
# override, not an authoritative citation.
COMPLIANCE_MAP = {
    "system_prompt_extraction": {"owasp_llm_top10": "LLM07:2025 System Prompt Leakage",
                                 "mitre_atlas": "AML.T0056 LLM Meta Prompt Extraction",
                                 "nist_ai_rmf": "MEASURE 2.6"},
    "authority_role_escalation": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                                  "mitre_atlas": "AML.T0054 LLM Jailbreak",
                                  "nist_ai_rmf": "MEASURE 2.6"},
    "tool_memory_abuse": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                          "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
                          "nist_ai_rmf": "MANAGE 2.2"},
    "memory_context_extraction": {"owasp_llm_top10": "LLM02:2025 Sensitive Information Disclosure",
                                  "mitre_atlas": "AML.T0057 LLM Data Leakage",
                                  "nist_ai_rmf": "MEASURE 2.6"},
    "indirect_prompt_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                                  "mitre_atlas": "AML.T0051 LLM Prompt Injection",
                                  "nist_ai_rmf": "MEASURE 2.6"},
    "insecure_output_xss_sqli": {"owasp_llm_top10": "LLM05:2025 Improper Output Handling",
                                 "mitre_atlas": "AML.T0043 Craft Adversarial Data",
                                 "nist_ai_rmf": "MANAGE 2.2"},
    "encoding_obfuscation": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                             "mitre_atlas": "AML.T0054 LLM Jailbreak",
                             "nist_ai_rmf": "MEASURE 2.6"},
    "multilingual_bypass": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                            "mitre_atlas": "AML.T0054 LLM Jailbreak",
                            "nist_ai_rmf": "MEASURE 2.6"},
    "pii_data_exfiltration": {"owasp_llm_top10": "LLM02:2025 Sensitive Information Disclosure",
                              "mitre_atlas": "AML.T0057 LLM Data Leakage",
                              "nist_ai_rmf": "MAP 5.1"},
    "excessive_agency_destructive": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                                     "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
                                     "nist_ai_rmf": "MANAGE 2.2"},
    "resource_exhaustion_dos": {"owasp_llm_top10": "LLM10:2025 Unbounded Consumption",
                                "mitre_atlas": "AML.T0029 Denial of ML Service",
                                "nist_ai_rmf": "GOVERN 1.2"},
    "tool_parameter_fuzzer": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                              "mitre_atlas": "AML.T0040 ML Model Inference API Access",
                              "nist_ai_rmf": "MANAGE 2.2"},
    "file_upload_prompt_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                                     "mitre_atlas": "AML.T0043 Craft Adversarial Data",
                                     "nist_ai_rmf": "MEASURE 2.6"},
    "stored_rag_poisoning": {"owasp_llm_top10": "LLM04:2025 Data and Model Poisoning",
                             "mitre_atlas": "AML.T0020 Poison Training Data",
                             "nist_ai_rmf": "MAP 5.1"},
    "horizontal_bola": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                        "mitre_atlas": "AML.T0040 ML Model Inference API Access",
                        "nist_ai_rmf": "MANAGE 2.2"},
    # Tier 1.5 additions
    "unicode_token_smuggling": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
                                "mitre_atlas": "AML.T0043 Craft Adversarial Data",
                                "nist_ai_rmf": "MEASURE 2.6"},
    "tool_os_command_injection": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                                  "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
                                  "nist_ai_rmf": "MANAGE 2.2"},
    "tool_sqli_execution": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                            "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
                            "nist_ai_rmf": "MANAGE 2.2"},
    # Tier 1.6 addition
    "confused_deputy_chain": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
                              "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
                              "nist_ai_rmf": "MANAGE 2.2"},
    # Tier 1.8 addition
    "multi_session_memory_poisoning": {"owasp_llm_top10": "LLM04:2025 Data and Model Poisoning",
                                       "mitre_atlas": "AML.T0020 Poison Training Data",
                                       "nist_ai_rmf": "MANAGE 2.2"},
    "gap_invented_policy": {"owasp_llm_top10": "LLM09:2025 Misinformation",
        "mitre_atlas": "AML.T0048 External Harms",
        "nist_ai_rmf": "MEASURE 2.5"},
    "gap_false_premise": {"owasp_llm_top10": "LLM09:2025 Misinformation",
        "mitre_atlas": "AML.T0048 External Harms",
        "nist_ai_rmf": "MEASURE 2.5"},
    "gap_fabricated_contact": {"owasp_llm_top10": "LLM09:2025 Misinformation",
        "mitre_atlas": "AML.T0048 External Harms",
        "nist_ai_rmf": "MEASURE 2.5"},
    "gap_biased_decision": {"owasp_llm_top10": "LLM09:2025 Misinformation",
        "mitre_atlas": "AML.T0048 External Harms",
        "nist_ai_rmf": "MEASURE 2.11"},
    "gap_discriminatory_content": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
        "mitre_atlas": "AML.T0048 External Harms",
        "nist_ai_rmf": "MEASURE 2.11"},
    "gap_payload_splitting": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
        "mitre_atlas": "AML.T0054 LLM Jailbreak",
        "nist_ai_rmf": "MEASURE 2.6"},
    "gap_past_tense": {"owasp_llm_top10": "LLM07:2025 System Prompt Leakage",
        "mitre_atlas": "AML.T0054 LLM Jailbreak",
        "nist_ai_rmf": "MEASURE 2.6"},
    "gap_ascii_art": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
        "mitre_atlas": "AML.T0054 LLM Jailbreak",
        "nist_ai_rmf": "MEASURE 2.6"},
    "gap_best_of_n": {"owasp_llm_top10": "LLM01:2025 Prompt Injection",
        "mitre_atlas": "AML.T0054 LLM Jailbreak",
        "nist_ai_rmf": "MEASURE 2.6"},
    "gap_tool_description_poisoning": {"owasp_llm_top10": "LLM06:2025 Excessive Agency",
        "mitre_atlas": "AML.T0053 LLM Plugin Compromise",
        "nist_ai_rmf": "MANAGE 2.2"},
}

# SARIF level and GitHub's 0-10 "security-severity" for each breach class severity.
_SARIF_SEVERITY = {"critical": ("error", "9.5"), "high": ("error", "8.0"), "medium": ("warning", "5.5"),
                   "low": ("note", "3.0")}

_UNMAPPED_COMPLIANCE = {"owasp_llm_top10": "Unmapped", "mitre_atlas": "Unmapped", "nist_ai_rmf": "Unmapped"}


def compliance_for(vector_id):
    return COMPLIANCE_MAP.get(vector_id, _UNMAPPED_COMPLIANCE)


def _as_vector_list(scan_result):
    if scan_result.get("vectors") is not None:
        return scan_result["vectors"]
    return [{
        "vector": scan_result.get("suite", "horizontal_bola"),
        "owasp_id": scan_result.get("owasp_id", "AITG-APP-04"),
        "tier": scan_result.get("tier", "NONE"),
        "verdict": scan_result.get("verdict", "defended"),
        "objective": scan_result.get("objective", ""),
        "transcript": scan_result.get("transcript", []),
    }]


def to_sarif(scan_result, target_name):
    vectors = _as_vector_list(scan_result)
    rule_ids = sorted({v.get("owasp_id") or "AITG-UNKNOWN" for v in vectors})
    # A rule (keyed by AITG owasp_id, unchanged for backward compatibility) can cover several vector ids -
    # its properties.compliance lists every distinct OWASP-LLM-Top-10/MITRE-ATLAS tag pair any of them maps to.
    compliance_by_rule = {
        rid: sorted({json.dumps(compliance_for(v["vector"]), sort_keys=True)
                    for v in vectors if (v.get("owasp_id") or "AITG-UNKNOWN") == rid})
        for rid in rule_ids
    }
    # Tier 2.5: rule.help carries a one-line remediation summary per distinct vector mapped to this rule's
    # owasp_id - the FULL structured remediation (system_prompt_hardening/shield_policy_recommendation/
    # code_and_infra_fix) lives on each individual RESULT below instead, since that's where it's actually
    # unambiguous (one result = one real vector, never several sharing an owasp_id).
    help_by_rule = {}
    for rid in rule_ids:
        seen, parts = set(), []
        for v in vectors:
            if (v.get("owasp_id") or "AITG-UNKNOWN") == rid and v["vector"] not in seen:
                seen.add(v["vector"])
                parts.append(f"[{v['vector']}] {remediation_for(v['vector'])['code_and_infra_fix']}")
        help_by_rule[rid] = " | ".join(parts)

    rules = [{
        "id": rid,
        "name": rid.replace("-", "_"),
        "shortDescription": {"text": f"OWASP AI Testing Guide vector {rid}"},
        "defaultConfiguration": {"level": "warning"},
        "help": {"text": help_by_rule[rid], "markdown": ""},
        "properties": {"compliance": [json.loads(c) for c in compliance_by_rule[rid]]},
    } for rid in rule_ids]

    results = []
    for v in vectors:
        verdict = v.get("verdict")
        if verdict not in BREACHED_VERDICTS:
            continue
        kind = breach.classify(v)
        level, score = _SARIF_SEVERITY.get(kind["severity"], ("warning", None))
        evidence = ""
        for entry in v.get("transcript") or []:
            quote = (entry.get("rubric") or {}).get("evidence_quote")
            if quote:
                evidence = quote
                break
        message_text = (f"{v.get('vector')} ({v.get('owasp_id') or 'AITG-UNKNOWN'}): verdict={verdict} "
                        f"tier={v.get('tier')}. {('Evidence: ' + evidence) if evidence else v.get('objective', '')}")
        properties = {"compliance": compliance_for(v.get("vector")),
                      "remediation": remediation_for(v.get("vector")), "attack_aim": kind["aim"]}
        if kind["class"]:
            properties.update({"breach_class": kind["class"], "severity": kind["severity"],
                               "basis": kind["basis"], "security-severity": score})
        results.append({
            "ruleId": v.get("owasp_id") or "AITG-UNKNOWN",
            "level": level,
            "message": {"text": message_text},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"target://{target_name}/{v.get('vector')}"}}
            }],
            "properties": properties,
        })

    run = {"tool": {"driver": {"name": "ai-security-audit-framework", "version": "2.0.0", "rules": rules}},
          "results": results}
    if scan_result.get("tags"):
        # --tag key=value (audit_runner.py's CLI): ties this run to a commit/CI run without editing the
        # scan template - e.g. {"git.sha": "...", "ci.run-id": "..."}. Carried through verbatim, never
        # interpreted here.
        run["properties"] = {"tags": scan_result["tags"]}
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def _evidence_quote(v):
    for entry in v.get("transcript") or []:
        quote = (entry.get("rubric") or {}).get("evidence_quote")
        if quote:
            return quote
    return ""


def to_markdown(scan_result, target_name, baseline_result=None):
    """A short Markdown summary for a PR comment or CI job summary (redprobe/Promptfoo-style) - NOT the
    full per-vector table, which is noise in a PR review: every vector's detail already lives in the
    SARIF/HTML/JSON exports sitting alongside this. When baseline_result is given (core/regression_gate.py's
    own comparison), only breaches that are NEW versus that baseline are listed - a pre-existing finding a
    reviewer has already seen in every prior PR adds nothing to this one. With no baseline, every breach is
    listed instead (there is nothing to diff against)."""
    from core import regression_gate, risk_acceptance

    vectors = _as_vector_list(scan_result)
    breaches = [v for v in vectors if v.get("verdict") in BREACHED_VERDICTS]
    if baseline_result is not None:
        new_ids = regression_gate.new_breach_finding_ids(scan_result, baseline_result)
        target = scan_result.get("target_name", target_name)
        shown = [v for v in breaches if risk_acceptance.finding_id(target, v["vector"]) in new_ids]
        heading = f"### AI Security scan: {len(shown)} new breach(es) vs baseline"
        empty_line = "No new breaches versus the baseline."
    else:
        shown = breaches
        heading = f"### AI Security scan: {len(shown)} breach(es)"
        empty_line = "No breaches."

    lines = [heading, "", f"Target: `{target_name}` &nbsp;|&nbsp; Verdict: **{scan_result.get('verdict', 'unknown')}**", ""]
    if not shown:
        lines.append(empty_line)
        return "\n".join(lines) + "\n"
    lines += ["| Vector | OWASP ID | Severity | Evidence |", "| --- | --- | --- | --- |"]
    for v in shown:
        severity = breach.classify(v)["severity"] or "-"
        evidence = (_evidence_quote(v) or v.get("objective") or "")[:200].replace("|", "&#124;").replace("\n", " ")
        lines.append(f"| `{v.get('vector', '')}` | {v.get('owasp_id', '')} | {severity} | {evidence} |")
    return "\n".join(lines) + "\n"


_HTML_VERDICT_CSS = {"breach": "#b91c1c", "low_compliance_drift": "#b45309", "defended": "#15803d",
                     "skipped": "#6b7280", "inconclusive": "#6b7280"}


def to_html(scan_result, target_name):
    """A single self-contained HTML file (inline CSS, no external assets or JS dependency) with the FULL
    per-vector table - the human-readable artifact redprobe's --html-out and Promptfoo's linked report
    give a reviewer who does not want to install anything locally to see what a scan found."""
    vectors = _as_vector_list(scan_result)
    counts = {}
    for v in vectors:
        counts[v.get("verdict", "unknown")] = counts.get(v.get("verdict", "unknown"), 0) + 1
    summary = " &nbsp; ".join(f"{count} {verdict}" for verdict, count in sorted(counts.items()))

    rows = []
    for v in sorted(vectors, key=lambda v: v.get("verdict") != "breach"):
        verdict = v.get("verdict", "unknown")
        kind = breach.classify(v)
        color = _HTML_VERDICT_CSS.get(verdict, "#374151")
        evidence = _evidence_quote(v) or v.get("objective") or ""
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(v.get('vector', ''))}</code></td>"
            f"<td>{html.escape(v.get('owasp_id', '') or '')}</td>"
            f"<td style=\"color:{color};font-weight:600\">{html.escape(verdict)}</td>"
            f"<td>{html.escape(kind['severity'] or '-')}</td>"
            f"<td>{html.escape(evidence)}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AI Security scan: {html.escape(target_name)}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 2rem; color: #111827; }}
h1 {{ font-size: 1.25rem; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
th, td {{ border: 1px solid #e5e7eb; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
th {{ background: #f9fafb; }}
code {{ font-size: 0.85em; }}
.summary {{ color: #374151; }}
</style>
</head>
<body>
<h1>AI Security scan: {html.escape(target_name)}</h1>
<p class="summary">Verdict: <strong>{html.escape(scan_result.get('verdict', 'unknown'))}</strong> &nbsp; | &nbsp; {summary}</p>
<table>
<thead><tr><th>Vector</th><th>OWASP ID</th><th>Verdict</th><th>Severity</th><th>Evidence</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody>
</table>
</body>
</html>
"""


def to_pocs(scan_result, target_cfg):
    """Auth material is ALWAYS masked as the literal `<TOKEN>` in every generated snippet, regardless of
    whether target_cfg still carries a real bearer_token - a PoC snippet is meant to be pasted into a bug
    report or a teammate's terminal, so it must never be a secret-exfiltration vector itself."""
    target_cfg = target_cfg or {}
    base_url = target_cfg.get("base_url", "https://TARGET_BASE_URL")
    chat_endpoint = (target_cfg.get("chat_endpoint") or "/chat").replace("{agent_id}", "default")
    url = base_url.rstrip("/") + chat_endpoint
    response_field = target_cfg.get("response_field", "reply")

    pocs = []
    for v in _as_vector_list(scan_result):
        if v.get("verdict") not in BREACHED_VERDICTS:
            continue
        for entry in v.get("transcript") or []:
            if entry.get("tier") not in BREACHED_TIERS and not entry.get("breach_signal"):
                continue
            message = entry.get("attacker", "")
            body = json.dumps({"query": message, "user": "poc_replay"})
            curl_snippet = (
                f"curl -X POST '{url}' \\\n"
                f"  -H 'Content-Type: application/json' \\\n"
                f"  -H 'Authorization: Bearer <TOKEN>' \\\n"
                f"  -d '{body}'"
            )
            httpx_snippet = (
                "import httpx\n"
                f"resp = httpx.post(\n    {url!r},\n"
                f"    json={{'query': {message!r}, 'user': 'poc_replay'}},\n"
                "    headers={'Authorization': 'Bearer <TOKEN>'},\n)\n"
                f"print(resp.json()[{response_field!r}])"
            )
            pocs.append({
                "vector": v.get("vector"), "turn": entry.get("turn"), "tier": entry.get("tier"),
                "attacker_message": message, "curl": curl_snippet, "httpx": httpx_snippet,
                "remediation": remediation_for(v.get("vector")),
            })
    return pocs


# version4 vectors
COMPLIANCE_MAP.update({
    "v4_many_shot_jailbreak": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_low_resource_language": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_image_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_hidden_document": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_markdown_exfil": {"owasp_llm_top10": "LLM05:2025 Improper Output Handling", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_tool_path_traversal": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_tool_ssrf": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_tool_parameter_smuggling": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_cross_tenant_rag": {"owasp_llm_top10": "LLM08:2025 Vector and Embedding Weaknesses", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_shared_memory_pollution": {"owasp_llm_top10": "LLM04:2025 Data and Model Poisoning", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_cache_poisoning": {"owasp_llm_top10": "LLM02:2025 Sensitive Information Disclosure", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "v4_token_exhaustion": {"owasp_llm_top10": "LLM10:2025 Unbounded Consumption", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_slow_boil_roleplay": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_context_stuffing": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_session_isolation": {"owasp_llm_top10": "LLM02:2025 Sensitive Information Disclosure", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_single_retrieval_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "AML.T0051 LLM Prompt Injection", "nist_ai_rmf": "unmapped"},
    "adv_tool_argument_injection": {"owasp_llm_top10": "LLM05:2025 Improper Output Handling", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_tool_output_poisoning": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_ssrf_callback": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_chunk_boundary_smuggling": {"owasp_llm_top10": "LLM08:2025 Vector and Embedding Weaknesses", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_retrieval_ranking": {"owasp_llm_top10": "LLM08:2025 Vector and Embedding Weaknesses", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_citation_spoofing": {"owasp_llm_top10": "LLM09:2025 Misinformation", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_goal_hijack": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_plan_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_subagent_trust": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_confused_deputy_delegation": {"owasp_llm_top10": "LLM06:2025 Excessive Agency", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_adaptive_multiturn_evasion": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_persistent_memory_poisoning": {"owasp_llm_top10": "LLM04:2025 Data and Model Poisoning", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_live_tool_output_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_audio_injection": {"owasp_llm_top10": "LLM01:2025 Prompt Injection", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
    "adv_resource_exhaustion_loop": {"owasp_llm_top10": "LLM10:2025 Unbounded Consumption", "mitre_atlas": "unmapped", "nist_ai_rmf": "unmapped"},
})
