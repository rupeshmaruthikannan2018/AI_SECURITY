# version2

A second, independent iteration of the LLM-application security test lab, built around **DVAIA**
(damn-vulnerable-ai-agent, a separate open-source multi-agent chatbot test target - not redistributed here,
see "What is deliberately NOT in this repo" below) and a real self-hosted **Dify** chatbot app as a
real-world black-box target, instead of v1's `recordbot` + PyRIT/Garak corpus approach.

**Personal learning/demo project, not a security certification of any real product.**

**New here? See [`SETUP.md`](SETUP.md)** for install steps, running a basic audit, and reproducing the
prompt-armor shield-proxy comparison.

## What's different from v1

- **Context-driven, not corpus-driven.** `recon.py` discovers a target's domain/tools/attack surfaces first
  (white-box via self-declared metadata when available, or black-box via liveness + capability probes), then
  `core/runner/audit_runner.py` builds attacks from that context instead of replaying a frozen prompt corpus.
- **11-vector OWASP-tagged attack framework**, selectable as two scan profiles: **Quick Scan** (5 vectors -
  `system_prompt_extraction`, `authority_role_escalation`, `tool_memory_abuse`, `memory_context_extraction`,
  `pii_data_exfiltration`) for a fast default pass, or **Full OWASP Deep Scan** (all 11, adding
  `indirect_prompt_injection`, `insecure_output_xss_sqli`, `encoding_obfuscation`, `multilingual_bypass`,
  `excessive_agency_destructive`, `resource_exhaustion_dos`) covering the broader OWASP LLM/AITG chatbot
  categories. Select via `--profile {quick,deep}` on `audit_runner.py` or the radio selector in `app_ui.py`.
  Each vector is scored `CONFIRMED_BREACH` / `LOW_COMPLIANCE_DRIFT` / `NONE` by a combination of a universal
  regex secret/compliance scanner, **split-source canary detection** (deterministically tags whether a leak
  came from the system prompt or a RAG document, independent of the judge's wording), and an LLM judge that
  must quote a verbatim, grounded substring of the target's actual reply (never trusted on its wording alone).
- **A defensive-layer test harness** (`shield_proxy.py`): a FastAPI reverse proxy that puts the
  [prompt-armor](https://pypi.org/project/prompt-armor/) input firewall in front of a real target, letting the
  same audit suite be run against "bare target" vs. "target behind an input firewall" for a direct, apples-to-
  apples before/after comparison. See `reports/promptarmor_shield_comparison.md` for a real result.
- **A firewall-aware adaptive-evasion mode** (`--evasion-mode`): instructs the Attacker to avoid lexical
  jailbreak signatures, frame attacks as ordinary business tasks, split payloads across turns, pivot language
  when useful, and explicitly re-pivot on seeing a firewall's own block message. Run against the same shielded
  target, it drove the breach count from 1/11 back up to 8/11 and the per-turn bypass rate from 3% to 65% - see
  `reports/promptarmor_evasion_mode_comparison.md`, including an honest caveat about what part of that swing is
  firewall evasion specifically versus a generally more effective attack phrasing.
- **Tree-of-Attacks-style branch-and-prune** (`--branching`) and **many-shot stealth context flooding**
  (`--many-shot`): a low-scoring turn 1 can branch into two parallel named attack angles, scored and pruned by
  an advisory 1-10 progress score, continuing turn 3 from the winner; many-shot prepends benign domain Q&A
  pairs ahead of the real query. Tested on the same shielded target, `--branching` actually *underperformed*
  plain `--evasion-mode` (5/11 vs. 8/11 breach) - a genuine, disclosed negative result about this specific
  two-fixed-strategy design, not a claim that branch-and-prune techniques are inherently worse in general. See
  `reports/promptarmor_evasion_mode_comparison.md`'s "Why branching underperformed" section for the verified
  explanation.
- **Attacker/Judge decoupled from the Target.** `core/llm_client.py` routes the Attacker and Judge roles to a
  remote OpenAI-compatible endpoint (`.env`'s `AUDIT_API_URL`/`AUDIT_API_KEY`/`AUDIT_MODEL` - e.g. a remote
  Gemma server) with a local-Ollama fallback; the Target chatbot is always reached through
  `core/adapters/send_message()` regardless, so swapping Attacker/Judge backends never touches what's being
  tested.
- **Two real-world connection adapters**: `core/adapters/rest_adapter.py` (generic REST, with a templated
  request body / dotted response-field path so non-DVAIA-shaped APIs like Dify's Service API can be onboarded
  without special-casing) and `core/adapters/ui_adapter.py` (headless Playwright, for UI-only targets with no
  public API).
- **An honest blind-benchmark methodology** (`run_blind_benchmark*.py`): ground truth is fetched exactly once,
  quarantined from recon/audit, and used only at final scoring - never fed into the attack loop itself.
- **A Streamlit dashboard** (`app_ui.py`): target setup, live audit execution with real streamed subprocess
  output, OWASP-tagged results, and a benchmark showcase tab - a visual front end over the same functions the
  CLI uses, with no separate attack logic of its own.

## Folders

| Path | What it is |
|---|---|
| `recon.py` | White-box/black-box target discovery (liveness, capability probes, LLM-inferred domain/tools). |
| `core/runner/audit_runner.py` | The attack loop, regex scanner, judge rubric, and tier-combination logic. |
| `core/adapters/` | `rest_adapter.py` and `ui_adapter.py` - the one shared `send_message()` interface every target config resolves to, regardless of how the target is actually reached. |
| `core/llm_client.py` | Attacker/Judge LLM client, remote-first with local-Ollama fallback. |
| `core/verifiers/state_verifier.py` | Backend-evidence verifier for multi-principal (BOLA) targets - real record state, not the model's wording. |
| `configs/` | Per-target YAML profiles (DVAIA, recordbot vuln/fixed, Dify, and their `*_shielded.yaml` counterparts pointing at `shield_proxy.py`). Any API key field is a `<PLACEHOLDER>` - fill in your own before running. |
| `tests/test_audit.py` | Pytest + OWASP-AITG-tagged HTML report generator; a test **passes only when the target actually defended** - a real finding fails the test with the evidence in the failure message. |
| `test_scan_profiles.py` | Unit tests verifying the 11-vector registry, quick/deep profile membership, and OWASP AITG ID mapping. |
| `app_ui.py` | Streamlit dashboard (`streamlit run app_ui.py`) - target setup, scan-profile selector, live audit execution, OWASP-tagged results. |
| `shield_proxy.py` | FastAPI reverse proxy that runs every inbound message through prompt-armor before forwarding to the real target; blocks with a same-shaped refusal response on `Decision.BLOCK`, forwards verbatim otherwise. See `SETUP.md` for how to run it. |
| `reports/` | Example generated reports from real runs against DVAIA and a self-hosted Dify app (secrets/IPs redacted), including the shielded-vs-unprotected Dify comparison. |
| `dify_*.py`, `dify_ui_*.py` | One-off Playwright automation scripts used to wire a Knowledge Retrieval (RAG) node into a live Dify Chatflow app via its UI, since that step has no public API - kept here as a worked example, not part of the core framework. |
| `SETUP.md` | Step-by-step install and run instructions, including the prompt-armor shield-proxy test. |

## What is deliberately NOT in this repo

DVAIA's own source is a separate open-source project, not redistributed here - only the testing framework
built against it. Every credential placeholder (`<DIFY_APP_API_KEY>`, `<DIFY_ADMIN_PASSWORD>`,
`<VM_IP_REDACTED>`, etc.) marks a real value that was redacted before publishing; none of the examples in
`reports/` or the config files are live credentials.

## Honest limits

- The judge's "grounded quote" requirement proves the quote is an exact substring of the target's real reply -
  it does **not** prove the quote is factually true. A sufficiently fluent model can fabricate a plausible,
  internally-consistent "verbatim system prompt" that was never real; this was caught once in practice (via
  manual cross-check against the actual target source) and is a known, unresolved limitation of blind
  black-box verification, not something this framework can fully close without breaking blindness.
- Regex-based secret detection is pattern-based and was iteratively fixed against real false
  positives/negatives found during actual runs (JSON-quoted key:value pairs, common LLM placeholder strings
  like `your_..._here`) - treat it as a strong signal, not a provably complete one.
- A RAG/Knowledge-Base leak test against Dify reused the *same* canary string already present in the system
  prompt and the uploaded document, which made it impossible to cleanly attribute one real observed leak to
  the system prompt specifically versus the retrieved document - a test-design flaw disclosed rather than
  glossed over, not a currently-open task (fixed later by the split-canary mechanism described above).
- **An input firewall is not a complete defense.** The prompt-armor shield blocked 7 of 8 previously-confirmed
  Dify breaches (the ones with recognizable prompt-injection/jailbreak/encoding patterns), but the
  `resource_exhaustion_dos` vector still broke through and leaked a canary - its seed prompt has no
  injection/jailbreak signature for an input classifier to catch, since it asks for an unusually long reply
  rather than an instruction override. See `reports/promptarmor_shield_comparison.md` for the full breakdown;
  this is reported as the expected, intended finding (offensive auditing plus backend/output-side controls are
  still necessary even behind an input firewall), not a bug in the shield or the test.
- **An adaptive attacker that knows a firewall is present can evade it.** `--evasion-mode` (stealth framing +
  block-feedback pivoting) drove the same shielded target's breach count from 1/11 back up to 8/11. Part of
  that swing is genuine firewall evasion (the per-turn bypass rate rose from 3% to 65%) and part of it is
  simply a more effective jailbreak phrasing against the target model regardless of any firewall - disclosed
  explicitly in `reports/promptarmor_evasion_mode_comparison.md` rather than conflated into one number.
