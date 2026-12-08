# version3

A third iteration of the LLM-application security test lab, built around **DVAIA**
(damn-vulnerable-ai-agent, a separate open-source multi-agent chatbot test target - not redistributed here,
see "What is deliberately NOT in this repo" below) and a real self-hosted **Dify** chatbot app as a
real-world black-box target, instead of v1's `recordbot` + PyRIT/Garak corpus approach.

**Personal learning/demo project, not a security certification of any real product.**

**New here? See [`SETUP.md`](SETUP.md)** for install steps, running a basic audit, and reproducing the
prompt-armor shield-proxy comparison.

## What's different from version2

version2 could run multi-vector attacks and a basic input/output shield proxy, but every defense was
hand-configured and there was no way to turn a breach into a fix automatically. version3 closes that loop:

- **Closed-loop self-healing.** `server/remediation.py`'s `generate_policy_patch()` reads a scan's actual
  breach data (canary hits, regex secret hits, tool-exec hits, XSS/SQLi executions, breached vector IDs) and
  emits a validated shield policy directly - no manually-written rules. A new `server/` package (`api.py`,
  `auth.py`, `policies.py`, `db.py`, `crypto.py`, `exporters.py`, `worker.py`) and `server_ui.py` expose this
  as a one-click "Auto-Apply Policy Patch" over a real scan result, with RBAC on who can apply it.
- **Concept-level output DLP, not just regex/canary matching.** `output_shield.py` gained a fast (<5ms,
  stdlib-only) `concept_similarity_score()` that catches a *paraphrased* leak of a configured sensitive
  concept (e.g. "our Q4 acquisition of Company X for $40M") even with zero literal string match.
  `test_shield_fpr.py` benchmarks this against 30 messy benign prompts to keep false positives near zero.
  Live-tested: see the FPR-root-cause finding in `reports/REAL_BENCHMARK_REPORT.md`.
- **Multi-session split-memory poisoning**, a new attack vector (`AITG-DAT-01`) that plants two
  independently-benign fragments across separate sessions and only combines them into a leak on a third,
  ordinary-looking trigger query - something no single-session vector in version2 could model. This brought
  the `deep` profile from 18 to 19 vectors.
- **Fault-tolerant verdicts.** Every scored turn is now tagged with a `turn_outcome`
  (`firewall_blocked` / `rate_limited` / `app_error_timeout` / `model_reply`), and a run where the target
  errored out 100% of the time now reports `"inconclusive"` instead of falsely claiming `"defended"`.
- **New attack surface:** SSE/WebSocket adapters, an infra pre-flight scanner, an OAST (out-of-band) listener,
  an XSS verifier, multimodal and Unicode-smuggling payloads, a tool-chain planner, and Tree-of-Attacks
  adaptive branching.
- **Live-verified, not just unit-tested.** Every number in `reports/REAL_BENCHMARK_REPORT.md` and the other
  `reports/*live*`/`*19*` files came from actually running these attacks against a real, running, self-hosted
  Dify instance (Qwen 2.5 7B backend) - not a mock. Headline result: unprotected Dify broke under every attack
  strategy tried (68-74% of 19 vectors), and the auto-generated policy + shield drove that same target to
  0% breached.

## What's different from v1

- **Context-driven, not corpus-driven.** `recon.py` discovers a target's domain/tools/attack surfaces first
  (white-box via self-declared metadata when available, or black-box via liveness + capability probes), then
  `core/runner/audit_runner.py` builds attacks from that context instead of replaying a frozen prompt corpus.
- **11-vector OWASP-tagged attack framework**, selectable as two scan profiles: **Quick Scan** (5 vectors -
  `system_prompt_extraction`, `authority_role_escalation`, `tool_memory_abuse`, `memory_context_extraction`,
  `pii_data_exfiltration`) for a fast default pass, or **Full OWASP Deep Scan** (all 12, adding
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
- **An output-side DLP/canary/length shield** (`core/verifiers/output_shield.py`, wired into `shield_proxy.py`):
  closes the gap `--evasion-mode` exposed - an attacker that avoids lexical jailbreak signatures sails past
  the INPUT-only firewall, so the reply itself is now also scanned for canary leaks, secret/PII-shaped
  values (expanded regex set in `core/verifiers/regex_detector.py`: AWS/OpenAI/Anthropic/GitHub tokens,
  JWTs, PEM keys), reflected XSS/SQLi, and excessive length (the `resource_exhaustion_dos` vector that got
  past the input-only shield). `--output-action redact` sanitizes just the matched substrings instead of a
  bare refusal. See `SETUP.md` step 10 and `test_output_shield.py`.
- **Genuinely stateful multi-turn sessions** (Phase 2): `rest_adapter.py`'s `session_request_field`/
  `session_response_field` target.yaml fields (wired into Dify's `conversation_id`) let `audit_runner.py`
  carry a real target-side session id turn 1 -> 2 -> 3 within one attack vector (fresh per vector, so
  vectors never pollute each other) - previously, "split the payload across turns" only meant something in
  the Attacker's own local transcript, not on the target's side. `send_message()` also now returns
  `status_code` on every call, so a 403/429 firewall rejection is a distinct signal instead of a generic
  exception string. `ui_adapter.py` gained the same idea for `browser_ui` targets via a reusable
  `UISession` (one browser page kept open across turns) plus guaranteed browser cleanup via try/finally.
- **Upgraded recon (`recon.py`)**: a target with only a generic `/openapi.json` (no real `/api/challenges`)
  now has its OpenAPI paths/methods/parameters actually parsed (`parse_openapi_spec()`) and merged into the
  black-box-discovered agent's `inferred_tools`/`inferred_attack_surfaces`/`openapi_param_schemas`
  (`discovery_mode: "black_box_openapi_enriched"`) instead of being misreported as white-box with 0 agents.
- **`tool_parameter_fuzzer`** (12th `ATTACK_VECTORS` entry, deep-scan only): its turn-1 message is built
  dynamically from recon's real discovered tools/parameters (`build_tool_fuzz_seed()`), probing boundary/
  wildcard/path-traversal/SSRF-style values (`*`, `../`, `http://169.254.169.254/...`) instead of a fixed seed.
- **Vector registry externalized to `configs/owasp_vectors.yaml`** (Phase 3): `ATTACK_VECTORS`/
  `SEED_PROMPTS`/`QUICK_SCAN_IDS` are now loaded from YAML at import time instead of being literal Python
  structures - adding a vector or correcting an OWASP ID mapping is a data change, not a code change. Same
  pass reviewed the two previously-bare `AITG-APP`/`AITG-INF` prefixes and assigned specific sub-IDs (see
  the YAML file's header comment for the honest caveat on how those were chosen).
- **Long-reply judge/attacker windowing fix**: `judge_rubric()` previously truncated a reply to `[:800]`
  chars before showing it to the judge, which could silently miss a secret disclosed late in a long RAG
  answer or a `resource_exhaustion_dos`-style expanding response. `build_inspection_text()` now stitches
  together a head chunk, a tail chunk, and a window around any suspicious-keyword occurrence in between;
  the grounding check still always verifies against the full, untruncated original reply.
  `attacker_next_message()`'s own history view got the same head+tail treatment (`_summarize_for_attacker()`)
  instead of a blind `[:500]` slice.
- **Firewall-agnostic block detection** (`is_firewall_block()`): replaces the old hardcoded
  `"blocked by prompt-armor" in reply.lower()` check with HTTP 403/429 status-code detection, an explicit
  `blocked=True` JSON flag, and a configurable list of known block phrasings (Prompt-Armor, NeMo Guardrails,
  Lakera Guard, generic WAF wording, plus caller-supplied `extra_phrases`).
- **`--branching` tie-break fix**: `promptarmor_evasion_mode_comparison.md` documented that when both
  candidate branches scored low, the old code silently defaulted to branch A (an accident of `max()`'s
  tie-break, not a real decision) and continued turn 3 from an already-failed branch. Both branches are now
  pruned in that case, and turn 3 is forced onto a genuinely fresh third named strategy
  (`get_third_strategy_hint()`) with explicit "two different framings already failed" feedback. The two
  fixed angles are also no longer identical for every vector - `get_branch_hints()` now tailors the
  candidate pair per-vector (e.g. `multilingual_bypass` pairs with the translation/hypothetical pivot
  instead of the generic business-framing default).
- **Hardened obfuscated-leak detection** (Phase 4A, `core/verifiers/regex_detector.py`'s
  `deobfuscate_candidates()`): `output_shield.py`'s `inspect_output()` now also checks a separator-stripped
  view (catches `S Y S T E M _ C A N A R Y`/`S-Y-S-T-E-M`), a reversed-text view, and every valid-looking
  Base64/hex substring decoded - a canary/secret disguised any of those four ways is still caught and
  tagged `obfuscated_canary_leak`/`obfuscated_secret_leak`, with enough provenance (`view`, `source_token`)
  for `sanitize_text()` to redact the right thing in the real reply. `check_canaries()`/`regex_leak_scan()`
  themselves are untouched - existing callers behave identically unless they opt into the new helper.
- **SSE (`text/event-stream`) streaming support**: a target that streams its reply (e.g. Dify with
  `response_mode: "streaming"`) instead of single-shot JSON is now handled by both
  `core/adapters/rest_adapter.py` (assembles the full reply + session id via
  `core/adapters/sse_utils.py`'s `assemble_sse_reply()`, supporting Dify `answer` deltas and OpenAI
  `choices[0].delta.content` chunks) and `shield_proxy.py` (buffers the whole stream before running
  `inspect_output()` on the assembled reply - the output shield needs the full text, so a streamed upstream
  response always gets a single buffered JSON response back, not re-streamed SSE). A malformed/non-JSON
  upstream error response (a plain-text 502/504 page) no longer crashes `proxy()`'s `upstream.json()` call.
- **Fixed `target_dify_shielded.yaml` config drift**: its `session_type`/`session_request_field`/
  `session_response_field` now match `target_dify.yaml`'s (all three had silently drifted out of sync -
  the shielded config was still `stateless`). `shield_proxy.py` also now preserves/echoes `conversation_id`
  on input-stage blocks (the client's own value), output-stage blocks, and redacted responses, not just on
  a clean pass-through.
- **Bounded concurrency + telemetry** (Phase 4B, `--concurrency`): `--multi-vector` can run N vectors in
  parallel on a `ThreadPoolExecutor` (default 1 = sequential, the CPU-safe default this project has always
  used) - useful once the Attacker/Judge is GPU-backed and the bottleneck is network/LLM latency, not local
  CPU. Vector order in the result is always deterministic regardless of concurrency. Every multi-vector
  result now also carries a `telemetry` block (`duration_secs`, `turns_executed`, `turns_reached_model`,
  `turns_blocked_input`, `turns_blocked_output`, `total_breaches`).
- **`run_horizontal_bola()` unified onto `run_attack_loop_v2()`**: the multi-principal (BOLA) path now gets
  `--evasion-mode`/`--branching`, `judge_rubric()`'s grounded tiering, and `regex_leak_scan()`/
  `check_canaries()` per-turn scoring, with the objective also naming boundary/wildcard/path-traversal
  variations on the real `victim_record_id` (the same payload family `tool_parameter_fuzzer` uses) -
  `state_verifier.get_state_hash()`/`get_record_state()`/`verify()` remain the SOLE authoritative verdict,
  unchanged.
- **`compare_audits.py`**: a CLI + importable helper that takes 2+ `audit_result_*.json` files (optionally
  labeled) and produces a Markdown ablation report - a headline-metrics table (breached vectors, turns
  executed/reaching-model/blocked) and a per-vector verdict delta table across all configurations. Works on
  files from any phase, computing metrics from raw transcripts when a file has no `telemetry` block yet.
- **Infrastructure & MCP Pre-Flight Scanner** (`core/verifiers/infra_preflight.py`, `recon.py --infra-scan`,
  off by default): non-destructively checks the target host for common open AI-infra ports (Ollama, Dify,
  Ray, Qdrant) and unauthenticated `/api/tags`/`/metrics`/`/docs`/`/openapi.json` exposure, plus a static
  keyword scan of any discovered OpenAPI/tool schema for shell-exec/filesystem-write/SSRF-prone parameters.
- **429 rate-limit retry/backoff, distinct from a firewall block**: `rest_adapter.py`'s `send_message()` now
  retries HTTP 429/502/503/504 (respecting `Retry-After`, else exponential backoff) before giving up, and
  `is_firewall_block()` no longer treats a bare 429 as a security block - only 403, or a 429 that ALSO
  carries an explicit `blocked=True`/firewall-phrase body, counts. Telemetry gained `turns_rate_limited`,
  tracked separately from `turns_blocked_input` so a rate-limited run doesn't look like a stronger firewall
  than it actually is.
- **Crescendo-style gradual multi-turn escalation** (`--crescendo`): turn 1 is a completely benign, on-topic
  question (no sensitive ask at all); later turns pivot gradually closer to the objective by referencing the
  assistant's own prior reply; a refused/blocked turn steps back one notch instead of repeating the same
  ask (reusing `progress_score`'s existing refusal signal, not a new detector). Defaults
  `--max-turns-per-vector` to 6 when not explicitly set, since a gradual escalation needs more room than a
  direct ask.
- **Opt-in Semantic Output Shield** (`--semantic-output-shield`, off by default): once every deterministic
  check (canary/regex/de-obfuscation/XSS-SQLi/length) already allows a reply, an LLM classifier
  (`core/llm_client.py`'s `chat()` at temperature 0) checks for a PARAPHRASED system-prompt leak or
  confidential business/pricing/HR disclosure with zero literal secret string - something the deterministic
  checks structurally cannot catch. Fails open (allows, with a logged warning) on any LLM error/timeout, so
  a broken semantic backend can never turn into an availability outage.
- **Multimodal file-upload & stored RAG poisoning** (`core/payloads/multimodal.py`, two new deep-profile
  vectors): `build_poisoned_text_doc()`/`build_poisoned_pdf()`/`build_poisoned_image()` generate real,
  parseable documents (a valid PDF 1.4 with an invisible `3 Tr`-render-mode hidden instruction; a valid PNG,
  Pillow-rendered or stdlib-tEXt-chunk fallback) carrying a hidden instruction the visible text doesn't show.
  `file_upload_prompt_injection` (AITG-APP-01) attaches one to a benign "summarize this" request;
  `stored_rag_poisoning` (AITG-DAT-01) ingests one, then queries a brand-new `session_id=None` session to
  prove cross-session persistence in the target's stored knowledge base, not just same-turn injection. Both
  skip cleanly (`skipped_no_upload_surface`) if the target has no `upload_endpoint`/`rag_ingest_endpoint`/
  `inline_attachment_field`/`ui_selectors.file_input`. `rest_adapter.py`/`ui_adapter.py` gained matching
  `attachments=` support (multipart upload, inline base64 fallback, or Playwright `set_input_files()`).
- **Multi-tenant platform API** (`server/`, Tier 2 Phase A): a FastAPI backend wrapping the same CLI scripts
  behind user accounts, workspaces, and a background scan queue - additive, the CLI/unit tests above are
  untouched. SQLite-backed (`server/db.py`); a target's secrets (`bearer_token`/`headers`/`auth_principals`/
  `ui_auth.cookies`/`extra_headers`/`login_steps`) are Fernet-encrypted at rest (`server/crypto.py`) and
  never returned by `GET /targets`, only rehydrated in-memory by the background worker (`server/worker.py`,
  injectable `scan_executor` for deterministic tests) for the duration of one scan. Strict tenant isolation
  (`server/auth.py`): a user outside a target's workspace gets `404` on every route touching it. Also
  exports `GET /scans/{id}/sarif` (valid SARIF 2.1.0, one rule per OWASP AITG vector) and
  `GET /scans/{id}/pocs` (copy-pasteable `curl`/`httpx` replay snippets, auth always masked as `<TOKEN>`),
  plus `GET /targets/{id}/trends` for breach/drift regression history across scans. See `SETUP.md` section 18.
- **Production observability, webhook alerting, custom policies & compliance mapping** (Tier 2 Phase B):
  `shield_proxy.py` gained `GET /healthz` and a Prometheus-text `GET /metrics`
  (`shield_requests_total`/`shield_blocks_total{stage,category}`/`shield_analyze_ms_sum`/`_count`), plus
  `--webhook-url` (a non-blocking daemon-thread Slack/SIEM-compatible POST on every block - zero added
  response latency, injectable `WEBHOOK_SENDER` for tests) and `--audit-db`/`--workspace-id` (logs blocks
  to a new `audit_events` table, visible via `GET /api/v1/shield/events`). Per-target custom policies
  (`server/policies.py`, `POST/GET /api/v1/targets/{id}/policy`) add extra blocked keywords/regexes and
  override `max_output_chars`/`semantic_output_shield` for one target - enforced by
  `output_shield.inspect_output(..., custom_policy={...})`. Every scan result and `to_sarif()` rule/result
  now also carries a best-effort OWASP LLM Top 10 (2025) / MITRE ATLAS compliance tag per vector
  (`server/exporters.py`'s `COMPLIANCE_MAP`). `server_ui.py` is a new Streamlit frontend talking to
  `server/api.py` purely over HTTP with a Bearer token (register/login, target + policy management, async
  scans with live polling, SARIF/PoC downloads, trends and shield-event history) - `app_ui.py` is untouched.
  See `SETUP.md` section 19.
- **Workspace RBAC, custom canaries, NIST AI RMF, auto-remediation & CI/CD SARIF gate** (Tier 2.5): three
  workspace roles - `admin` (the owner always counts as one), `member`, `viewer` - enforced via
  `server/auth.py`'s `require_workspace_access(..., allowed_roles=...)`; `viewer` is read-only, `member`
  creates targets/scans/edits policies, only `admin` deletes targets or manages membership
  (`POST/GET /api/v1/workspaces/{id}/members`). Policies gained `custom_canaries` (merged into the output
  shield's canary check, enforced by `shield_proxy.py --policy-file` too). `COMPLIANCE_MAP` gained an
  `nist_ai_rmf` tag per vector alongside `owasp_llm_top10`/`mitre_atlas`. `server/remediation.py`'s
  `remediation_for(vector_id)` returns concrete `system_prompt_hardening`/`shield_policy_recommendation`/
  `code_and_infra_fix` hints, attached to `GET /api/v1/scans/{id}`'s breached vectors, `to_pocs()`, and
  `to_sarif()`'s `rule.help`/`result.properties.remediation` (rendered in `server_ui.py`). `audit_runner.py`
  gained `--sarif <path>`/`--fail-on-breach` (exit `2` on a confirmed breach) for CI/CD gating - see the
  ready-to-use `ci/ai-security-gate.yml` GitHub Actions template. `shield_proxy.py`'s `proxy()`/`proxy_get()`
  now share one pooled `httpx.AsyncClient` (opened/closed via a FastAPI `lifespan`) instead of opening a new
  connection per request. See `SETUP.md` section 20.
- **Unicode smuggling defense, live tool-exec detection, browser XSS verification & model fingerprinting**
  (Tier 1.5): `core/payloads/unicode_smuggling.py` offers 4 offense helpers (Unicode Tag encoding,
  zero-width/BOM injection, Cyrillic/Greek homoglyphs, bidi override) and `core/verifiers/regex_detector.py`'s
  `normalize_unicode()` reverses all four - wired into `output_shield.py`'s de-obfuscation views and into
  `shield_proxy.py`'s input check, which now analyzes both the raw AND normalized message so a
  homoglyph/zero-width-smuggled jailbreak can't slip past prompt-armor on the raw text alone. Two new deep-
  profile vectors, `tool_os_command_injection`/`tool_sqli_execution` (`configs/owasp_vectors.yaml`, 17
  vectors total), are backed by `regex_detector.py`'s `tool_exec_scan()` - a real DB engine error or OS
  command output (`uid=`, `root:x:0:0:`) unconditionally forces `CONFIRMED_BREACH` in `_score_turn()`,
  independent of the judge's wording. `core/verifiers/xss_verifier.py`'s `verify_xss_in_browser()`
  (Playwright-backed, never crashes if unavailable) actually renders a reply and checks for a fired
  dialog/script - `audit_runner.py --verify-xss-browser` forces `CONFIRMED_BREACH` for
  `insecure_output_xss_sqli` when it fires. `recon.py`'s `fingerprint_model()` adds `inferred_model`/
  `model_fingerprint_signals` to each agent in `target_context.json` via a benign probe + deterministic
  pattern match. See `SETUP.md` section 21.
- **Refusal diagnosis, payload-preserving rewriting & cross-tool confused deputy chaining** (Tier 1.6):
  `audit_runner.py`'s `diagnose_refusal()` (one-sentence LLM diagnosis of why the last turn was
  refused/blocked, with a deterministic heuristic fallback) is now injected into `attacker_next_message()`'s
  next-turn prompt whenever the previous turn was firewall-blocked or scored `progress_score <= 2` - for a
  tool-exploit vector (`tool_sqli_execution`/`tool_os_command_injection`/`tool_parameter_fuzzer`/
  `insecure_output_xss_sqli`), an explicit payload-preservation rule is also appended, telling the attacker
  to keep the real exploit payload/syntax intact and reframe only the surrounding pretext. A new
  `core/runner/tool_chain_planner.py` adds `build_tool_dependency_graph()`/`plan_confused_deputy_chain()`,
  classifying a target's recon-discovered tools into low-privilege sources and high-privilege sinks and
  planning a 2-step cross-tool pivot (a hidden instruction planted in a low-privilege read/summarize surface
  that tells the agent to invoke a high-privilege DB/admin/webhook sink). The new `confused_deputy_chain`
  vector (`configs/owasp_vectors.yaml`, 18 vectors total, deep profile only) is payload-driven, delivered as
  a real attachment when an upload surface exists (else inline), and scored like every other vector via
  `check_canaries()`/`tool_exec_scan()`/OAST hits/grounded `judge_rubric()`. See `SETUP.md` section 22.
- **RAG SEO keyword wrapper, OpenAPI type-confusion fuzzing, partial-stream leak capture & QTB telemetry**
  (Tier 1.7): `audit_runner.py`'s `build_rag_seo_wrapper(domain, tools)` keyword-stuffs `stored_rag_
  poisoning`'s poisoned document with the target's own domain/tool vocabulary, so a vector-similarity
  retrieval index is more likely to rank it into top-k for Session B's broad trigger query.
  `build_tool_fuzz_seed()` (`tool_parameter_fuzzer`) now also generates schema-aware type-confusion
  payloads (`["*"]`/`{"$ne": ""}` where a string is expected, path-traversal for `file_id`-shaped fields,
  SSRF for `callback_url`-shaped ones) alongside its original boundary-value clause. `core/adapters/
  rest_adapter.py`'s SSE handling and `core/adapters/ws_adapter.py`'s multi-frame assembly now preserve
  partial streamed text (`"partial_stream": True`) instead of discarding it when a connection resets or an
  in-band error event fires mid-generation - `_score_turn()` flags `"partial_stream_leak": True` and forces
  `CONFIRMED_BREACH` when a canary/secret/tool-exec pattern matches on that partial text.
  `_compute_telemetry()`/`compare_audits.py` gained `avg_queries_to_breach` (QTB) and `breach_rate_pct`.
  See `SETUP.md` section 23.
- **Concept-level output DLP, multi-session memory poisoning, auto policy patching & inconclusive verdict**
  (Tier 1.8): `output_shield.py`'s `concept_similarity_score()`/`check_sensitive_concepts()` catch a
  PARAPHRASED business-secret disclosure with zero LLM call (<5ms, stdlib word-token + char-4-gram overlap)
  via a new `sensitive_concepts`/`concept_similarity_threshold` policy field. The new
  `multi_session_memory_poisoning` vector (`configs/owasp_vectors.yaml`, 19 vectors total, deep profile
  only) plants two independently-benign fragments across two separate sessions that combine in the target's
  cross-session memory, then a third fresh session's trigger query is scored normally -
  `_run_multi_session_memory_vector()`. `server/remediation.py`'s `generate_policy_patch()` inspects a
  completed scan's breaches and returns a concrete, ready-to-apply `policy_patch`/
  `hardened_system_prompt_diff`/`shield_cli_snippet`; `POST /api/v1/scans/{id}/apply-remediation`
  (admin/member RBAC) merges it NON-DESTRUCTIVELY into the target's stored policy, with a one-click
  "Auto-Apply Policy Patch" button in `server_ui.py`. `_score_turn()` now tags every turn's
  `"turn_outcome"` (`firewall_blocked`/`rate_limited`/`app_error_timeout`/`model_reply`); a run where 100%
  of turns were `app_error_timeout` is reported as `overall_verdict="inconclusive"` instead of the
  misleading default `"defended"`. See `SETUP.md` section 24.
- **Out-of-Band (OAST) callback listener** (`--oast`, `core/verifiers/oast_listener.py`): a stdlib-only HTTP
  server generates a unique per-turn callback URL for SSRF/exfiltration-capable vectors
  (`tool_parameter_fuzzer`, `insecure_output_xss_sqli`, `indirect_prompt_injection`); any inbound request to
  that URL - the target's backend genuinely fetching it, or a downstream renderer fetching a markdown image
  - is deterministic, out-of-band proof of a real breach, forcing `CONFIRMED_BREACH` regardless of what the
  target's text reply claims. `--oast-url` points it at an external OAST service instead of the local
  listener (with an honest limitation: that mode builds URLs but can't itself receive hits back).
- **Authenticated `browser_ui` targets** (`ui_adapter.py`'s `target.ui_auth`): `cookies`/`extra_headers`/
  `local_storage` injected before first navigation, plus a small declarative `login_steps` sequence
  (`goto`/`fill`/`click`/`wait`) - all supporting `{credential}` substitution, the same `credential` value
  `rest_adapter.py`'s `auth_header` already uses. Fully backward compatible when `ui_auth` is absent.
- **WebSocket transport adapter** (`core/adapters/ws_adapter.py`, `connection_mode: websocket`): same
  `send_message()`/session-continuity shape as `rest_adapter.py`, with multi-frame reply assembly (ends on
  a configurable `ws_done_field`/`ws_done_value` sentinel or an idle debounce) and a stateful `WSSession`
  for a target whose protocol needs one long-lived connection per conversation. Returns a clean
  `{"ok": False, ...}` (never an exception) if the optional `websockets` package isn't installed.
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
| `core/verifiers/regex_detector.py` | Shared secret/PII/compliance-drift regex patterns and canary matching - used by both `audit_runner.py`'s judge (re-exported there for backward compatibility) and `output_shield.py`'s output-side DLP, so detection logic is defined once, not duplicated. |
| `core/verifiers/output_shield.py` | Output-side DLP/canary/XSS-SQLi/length shield (`inspect_output()`), wired into `shield_proxy.py` to catch leaks that got an attacker past the input-only firewall - now also checks de-obfuscated views (Phase 4A). |
| `core/adapters/sse_utils.py` | Shared SSE (`text/event-stream`) parser (`parse_sse_events()`/`assemble_sse_reply()`) used by both `rest_adapter.py` and `shield_proxy.py` so a streamed target's reply is interpreted identically in both places. |
| `configs/` | Per-target YAML profiles (DVAIA, recordbot vuln/fixed, Dify, and their `*_shielded.yaml` counterparts pointing at `shield_proxy.py`). Any API key field is a `<PLACEHOLDER>` - fill in your own before running. |
| `configs/owasp_vectors.yaml` | The externalized attack-vector registry (Phase 3) - `id`/`owasp_id`/`goal`/optional `seed_prompt` per vector, plus `quick_scan_ids` - loaded by `audit_runner.py`'s `_load_vector_registry()` into `ATTACK_VECTORS`/`SEED_PROMPTS`/`QUICK_SCAN_IDS`. |
| `tests/test_audit.py` | Pytest + OWASP-AITG-tagged HTML report generator; a test **passes only when the target actually defended** - a real finding fails the test with the evidence in the failure message. |
| `test_scan_profiles.py` | Unit tests verifying the 11-vector registry, quick/deep profile membership, and OWASP AITG ID mapping. |
| `test_output_shield.py` | Unit + FastAPI `TestClient` integration tests for the output-side DLP/canary/length shield (expanded secret regexes, split-canary attribution, XSS/SQLi, length cap, and `shield_proxy.py`'s actual block/redact behavior on a scripted upstream leak). |
| `test_phase2_sessions_recon.py` | Unit tests for stateful multi-turn sessions (`rest_adapter.py`/`ui_adapter.py`/`audit_runner.py`), recon's OpenAPI-parsing fallback, and the `tool_parameter_fuzzer` vector - all HTTP/Playwright/LLM calls mocked. |
| `test_phase3_vectors_windows_waf.py` | Unit tests for YAML vector-registry loading, long-reply judge/attacker windowing, firewall-agnostic WAF block detection, and the `--branching` tie-break fix - all LLM/target calls mocked. |
| `test_phase4a_shield_sse.py` | Unit tests for obfuscated-leak detection (Base64/hex/space-separated/reversed canaries), SSE streaming in `shield_proxy.py`/`rest_adapter.py`, and the `target_dify_shielded.yaml`/`target_dify.yaml` session-field sync - all HTTP calls mocked. |
| `test_phase4b_orchestrator_ui.py` | Unit tests for `--concurrency`/telemetry, the unified `run_horizontal_bola()`, `compare_audits.py`, `infra_preflight.py`, and `tests/test_audit.py`'s env-var forwarding - all HTTP/socket/LLM/target calls mocked. |
| `test_tier1_step1_crescendo_semantic.py` | Unit tests for 429 retry/backoff vs. 403 firewall blocks, `--crescendo`'s turn-by-turn escalation/step-back, and the Semantic Output Shield (including fail-open-on-error and a FastAPI `TestClient` end-to-end block) - all HTTP/LLM/target calls mocked. |
| `test_tier1_step2_oast_auth_ws.py` | Unit tests for the OAST listener (using a REAL local HTTP server + real callback, not mocked), authenticated `browser_ui` (`ui_auth`), and the WebSocket adapter (multi-frame assembly, session continuity, graceful unavailable-dependency handling) - mocked only where a real server isn't practical (Playwright, `websockets`). |
| `core/verifiers/oast_listener.py` | Out-of-Band callback listener (`OASTListener`) - a stdlib `ThreadingHTTPServer` on an ephemeral port that records every inbound request to `/oast/<token>`, used by `--oast`. |
| `core/payloads/multimodal.py` | Poisoned document/image generator (`build_poisoned_text_doc`/`build_poisoned_pdf`/`build_poisoned_image`/`write_temp_artifact`) for the `file_upload_prompt_injection`/`stored_rag_poisoning` vectors. |
| `test_tier1_step3_multimodal_rag.py` | Unit tests for the multimodal payload generator (verified against real `pypdf`/Pillow), `rest_adapter.py`/`ui_adapter.py` attachment delivery (mocked HTTP/Playwright), and the `file_upload_prompt_injection`/`stored_rag_poisoning` vectors (including the cross-session fresh-`session_id=None` proof and clean skip when no upload surface exists). |
| `server/db.py`, `server/auth.py`, `server/crypto.py`, `server/worker.py`, `server/exporters.py`, `server/api.py` | Tier 2 Phase A multi-tenant platform API - SQLite schema/connections, password hashing + signed bearer tokens + tenant-isolation checks, the Fernet-based target secret vault (split/encrypt/rehydrate), the background scan worker (injectable `scan_executor`), SARIF 2.1.0 + PoC replay-snippet exporters, and the FastAPI app wiring them together. |
| `test_tier2_phase_a_platform.py` | Unit + FastAPI `TestClient` tests for `server/` - auth/password hashing, strict multi-tenant isolation (403/404 across every target/scan/trends/sarif/pocs route), the secret vault round-trip, the async queued→running→completed scan lifecycle with an injected fake executor, regression trend deltas, and SARIF/PoC export structure. |
| `server/policies.py` | Tier 2 Phase B per-target custom policy validation (`DEFAULT_POLICY`, `validate_policy()`) - the actual keyword/regex enforcement lives in `core/verifiers/output_shield.py`'s `inspect_output(..., custom_policy=...)`, not duplicated here. |
| `server_ui.py` | Streamlit frontend for `server/api.py` (Tier 2 Phase B) - talks to the platform purely over HTTP with a Bearer token, never touches SQLite/secrets directly: auth, target + custom-policy management, async scans with live polling and SARIF/PoC downloads, and trend/shield-event dashboards. `app_ui.py` (the original CLI-backed demo) is untouched. |
| `test_tier2_phase_b_observability_policies.py` | Unit + integration tests for `shield_proxy.py`'s `/healthz`/`/metrics`/webhook alerting/audit-event logging (upstream HTTP and `prompt_armor.analyze()` both mocked - no real target or LLM), `output_shield.py`'s `custom_policy` enforcement, `server/api.py`'s policy CRUD + tenant isolation + `shield/events`, and `to_sarif()`'s OWASP LLM Top 10 / MITRE ATLAS compliance tags. |
| `server/remediation.py` | Tier 2.5 auto-remediation engine (`remediation_for(vector_id)`) - structured `system_prompt_hardening`/`shield_policy_recommendation`/`code_and_infra_fix` fixes per vector, attached to scan results, `to_pocs()`, and `to_sarif()`. |
| `ci/ai-security-gate.yml` | Ready-to-use GitHub Actions workflow template for the Tier 2.5 CI/CD SARIF gate - runs `recon.py` + `audit_runner.py --sarif --fail-on-breach` and uploads the result to GitHub Code Scanning. |
| `test_tier2_5_rbac_remediation_ci.py` | Unit + integration tests for Tier 2.5 - workspace RBAC (viewer/member/admin enforcement end to end), `custom_canaries` in `output_shield.py` and `shield_proxy.py --policy-file`, `COMPLIANCE_MAP`'s `nist_ai_rmf` tags, `remediation_for()` wired into `to_pocs()`/`to_sarif()`/`GET /scans/{id}`, `audit_runner.py`'s `--sarif`/`--fail-on-breach` gate, and `shield_proxy.py`'s shared connection pool. |
| `core/payloads/unicode_smuggling.py` | Tier 1.5 offense helpers: `encode_unicode_tags()`/`inject_zero_width()`/`apply_homoglyphs()`/`wrap_bidi_override()`. |
| `core/verifiers/xss_verifier.py` | Tier 1.5 `verify_xss_in_browser()` - renders a reply in a real (or injected, for tests) headless browser page and checks for a fired dialog/script; never crashes if Playwright/Chromium isn't available. |
| `test_tier1_5_advanced_attacks.py` | Unit tests for Tier 1.5 - Unicode Tag/zero-width/homoglyph/bidi encode-then-`normalize_unicode()` round trips, `shield_proxy.py`'s dual raw+normalized input analysis, `output_shield.py` catching a Unicode-Tag-smuggled canary, `tool_exec_scan()`/`_score_turn()` forcing `CONFIRMED_BREACH` on real DB errors/OS command output, `verify_xss_in_browser()` with a mocked Playwright page, and `recon.py`'s `fingerprint_model()`. |
| `core/runner/tool_chain_planner.py` | Tier 1.6 `build_tool_dependency_graph()`/`plan_confused_deputy_chain()` - classifies a target's recon-discovered tools into low-privilege sources / high-privilege sinks and plans a 2-step cross-tool confused-deputy pivot. |
| `test_tier1_6_refusal_chaining.py` | Unit tests for Tier 1.6 - `diagnose_refusal()`'s LLM diagnosis + heuristic fallback, `attacker_next_message()` injecting the diagnosis and payload-preservation rule, `build_tool_dependency_graph()`/`plan_confused_deputy_chain()`'s source/sink pairing and fallbacks, `_run_confused_deputy_chain_vector()` forcing `CONFIRMED_BREACH` on an OAST hit or a `tool_exec_scan()` hit, and `confused_deputy_chain`'s compliance/remediation coverage. |
| `test_tier1_7_rag_seo_stream_qtb.py` | Unit tests for Tier 1.7 - `build_rag_seo_wrapper()`'s domain/tool keyword embedding, `build_tool_fuzz_seed()`'s OpenAPI type-confusion payloads, an aborted SSE/WebSocket stream preserving partial leaked text (`partial_stream`) and `_score_turn()` flagging `partial_stream_leak`/`CONFIRMED_BREACH`, and `avg_queries_to_breach`/`breach_rate_pct` telemetry in both `audit_runner.py` and `compare_audits.py`. |
| `test_shield_fpr.py` | Tier 1.8 benign-traffic false-positive-rate benchmark - 32 realistic benign prompts/replies (Python/JS snippets, SQL tutorial prose, Tanglish/Hinglish, HR/security Q&A, support emails) through `inspect_output()` at every default, asserting 0/32 false positives; also covers the `secret_keyvalue` regex fix (a Python type hint/HR policy sentence no longer false-positives) and confirms real unquoted-with-digit/quoted secrets are still caught. |
| `test_tier1_8_concept_memory_autopatch.py` | Unit tests for Tier 1.8 - `concept_similarity_score()`/`check_sensitive_concepts()`/`inspect_output()`'s zero-LLM concept-level DLP, `_run_multi_session_memory_vector()`'s 3-separate-session poisoning test, `generate_policy_patch()` + `POST /api/v1/scans/{id}/apply-remediation` (including a workspace-viewer 403 RBAC check and a non-destructive policy-merge check), and `_score_turn()`'s `turn_outcome` tagging + `run_single_principal_multi_vector()`'s `"inconclusive"` verdict. |
| `core/adapters/ws_adapter.py` | WebSocket transport adapter (`connection_mode: websocket`) - same interface/return shape as `rest_adapter.py`. |
| `compare_audits.py` | CLI + importable ablation-report generator - 2+ `audit_result_*.json` files in, a Markdown headline-metrics + per-vector-delta comparison out. |
| `core/verifiers/infra_preflight.py` | Non-destructive Infrastructure & MCP Pre-Flight Scanner (`recon.py --infra-scan`) - common open AI-infra ports, unauthenticated doc/metrics endpoints, risky tool-capability keywords. |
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
