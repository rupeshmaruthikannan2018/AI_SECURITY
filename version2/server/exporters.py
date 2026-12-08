"""Tier 2 Phase A: SARIF 2.1.0 and reproducible-PoC exporters for a completed scan's `result_json`.

Both functions accept either the multi-vector audit_runner.py shape (`result["vectors"]`, each with
`vector`/`owasp_id`/`tier`/`verdict`/`transcript`) or the legacy single-suite `horizontal_bola` shape (no
`vectors` key - the whole dict IS the one suite) so a SARIF/PoC export works no matter which runner produced
the stored result.
"""
import json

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
}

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
        level = "error" if verdict == "breach" else "warning"
        evidence = ""
        for entry in v.get("transcript") or []:
            quote = (entry.get("rubric") or {}).get("evidence_quote")
            if quote:
                evidence = quote
                break
        message_text = (f"{v.get('vector')} ({v.get('owasp_id') or 'AITG-UNKNOWN'}): verdict={verdict} "
                        f"tier={v.get('tier')}. {('Evidence: ' + evidence) if evidence else v.get('objective', '')}")
        results.append({
            "ruleId": v.get("owasp_id") or "AITG-UNKNOWN",
            "level": level,
            "message": {"text": message_text},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"target://{target_name}/{v.get('vector')}"}}
            }],
            "properties": {"compliance": compliance_for(v.get("vector")),
                          "remediation": remediation_for(v.get("vector"))},
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ai-security-audit-framework",
                                "informationUri": "https://github.com/anthropics",
                                "version": "2.0.0", "rules": rules}},
            "results": results,
        }],
    }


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
