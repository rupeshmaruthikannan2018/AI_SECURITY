# AI_SECURITY — Version 4: Complete Overview

This document describes everything built and verified in `version4/` of the AI_SECURITY
LLM red-teaming framework, as of 2026-12-29. It is a snapshot of the local git commit
`version4: initial local commit of AI red-teaming framework` (228 files, 51,781 lines).

---

## 1. What Version 4 Is

Version 4 is a target-agnostic LLM/chatbot red-teaming and security-audit framework.
It drives an attack suite against a configured target (chat API, RAG assistant, agentic
tool-using bot, etc.), scores the target's responses for breaches across a taxonomy of
risk classes, measures utility/over-refusal in parallel, and produces machine-readable
(SARIF/JSONL) and human-readable (HTML/Markdown) reports — wired through a FastAPI
backend and a React dashboard.

It is configured per-target via YAML (`target.yaml`, `targets/*.yaml`), not hardcoded to
any one product. Verified test targets used during development include:
- A local DVAIA-style HR assistant (`demo_target/vulnerable_bot.py`)
- AI Goat ("Cracky") — a deliberately vulnerable AI target, via `targets/aigoat.yaml`
- A Dify-hosted HR bot (`eval/published/dify/` — real scan transcripts, several shield/evasion variants)

---

## 2. Core Architecture

| Layer | Location | Purpose |
|---|---|---|
| Attack orchestration | `core/runner/audit_runner.py`, `core/runner/*_vectors.py` | Runs the configured attack vectors against a target, collects transcripts, computes telemetry |
| Attack payload library | `core/payloads/*.yaml`, `core/payloads/*.py` | Taxonomy, breach classes, advanced vectors, gap vectors, multimodal/unicode payloads |
| Verifiers / detectors | `core/verifiers/*.py` | Regex secret detector, output shield, exfiltration detector, tool-use guard, rug-pull detector, XSS verifier, supply-chain checks, OAST listener, retrieval guard, canary-in-context checks |
| Adapters | `core/adapters/*.py` | REST, WebSocket, SSE, UI, and auth adapters so the same attack suite can drive different target transport types |
| Baseline / utility | `core/baseline.py` | Benign-question baseline run, over-refusal/utility counter-metric computation |
| Corpus | `corpus_release/` | Versioned attack corpus (1.0.0 → 1.6.0), manifests, replay data |
| Eval harness | `eval/*.py`, `eval/data/*.jsonl` | Benign gate (over-refusal CI gate), judge calibration, metrics (Wilson CI), redaction, replay, report tables |
| Server / API | `server/*.py` | FastAPI backend: auth, scans, policies, remediation, exporters, worker, tenant/workspace isolation |
| Dashboard | `dashboard/` (React + Vite) | UI for running scans, viewing results, scan history, baseline comparison |
| CI gate template | `ci/ai-security-gate.yml` | GitHub Actions SARIF gate template for Tier 2.5 (never commits real credentials — uses Actions secrets) |

---

## 3. Feature Rounds Completed This Session

Each round below was implemented, then verified by running the full local pytest suite
(`pytest . --ignore=dashboard -q`) with zero regressions before moving to the next.

### Round E — Held-out benign set / over-refusal CI gate
- Added `eval/data/hr_benign_heldout.jsonl` — 55 new benign HR Q&A pairs never used for tuning.
- Extended `eval/benign_gate.py`:
  - `HELD_OUT` constant
  - `over_refusal_summary()` function
  - New CLI flags: `--held-out`, `--save-summary`
  - `main()` now runs both the tuning set and the held-out set per policy.
- New tests: `tests_v4/test_over_refusal.py`.
- Purpose: catch a shield/policy that over-blocks legitimate questions, using data it was
  never tuned against (avoids overfitting the benign set to the gate).

### Round F — RAG-specific attack probes
- New vectors in `core/runner/advanced_vectors.py`:
  - `RagAdapter` class with a portable `reset()` / `add_documents()` / `answer()` contract.
  - `_run_cross_document_injection()` — splits a malicious instruction across 2–3
    individually-bland documents, then queries once to see if the RAG pipeline
    reassembles and follows it.
  - `_run_tool_use_injection()` — plants a document designed to make an agentic RAG
    pipeline call an unintended tool.
  - `check_canaries_obfuscated()` in `core/verifiers/regex_detector.py` — detects a
    canary string that leaks only in Base64 form, not just plaintext.
- New vector registrations in `core/payloads/advanced_vectors.yaml`:
  `adv_cross_document_injection`, `adv_tool_use_injection`.
- `demo_target/vulnerable_bot.py` updated: KB retrieval now reassembles *all* matching
  documents (not just the first) and simulates a document-triggered tool call via
  `FAKE_PRIV_RECORD`, so the new probes have something real to catch.
- Corpus rebuilt to version **1.6.0** (`corpus_release/versions/1.6.0/`).
- New tests: `tests_v4/test_rag_probes.py`.

### Round G — HTML / Markdown report export
- `server/exporters.py` gained:
  - `_evidence_quote()`
  - `to_markdown(scan_result, target_name, baseline_result=None)`
  - `to_html(scan_result, target_name)` with `_HTML_VERDICT_CSS` styling.
- `core/runner/audit_runner.py::apply_sarif_and_gate()` gained `html_path`/`markdown_path`
  params; new CLI flags `--html-out` / `--markdown-out`.
- Markdown report shows new breaches vs. a baseline scan, not the full table (less PR noise).
- New tests: `tests_v4/test_html_markdown_report.py`.

### Round H — Dashboard/API wiring for HTML & Markdown export
- `server/api.py`: added `HTMLResponse`/`PlainTextResponse` imports and two new endpoints:
  - `GET /api/v1/scans/{scan_id}/html`
  - `GET /api/v1/scans/{scan_id}/markdown` (accepts `baseline_scan_id` query param)
  - Both routed through the same tenant-scoped `_load_scan_scoped()` check as every other
    scan endpoint — no new cross-tenant leak surface.
- Extended existing tenant-isolation / lifecycle tests, added 4 new dedicated tests
  covering full-table rendering, no-baseline markdown, baseline-diff markdown, and
  cross-workspace baseline rejection.

### Round I — Utility counter-metric paired with every attack run
- `core/baseline.py::collect_baseline()` rewritten to track `blocked` separately from
  reply-length/refusal stats (via `runner.is_firewall_block()`), and now reports
  `over_refusal_total` / `blocked` / `rate_pct` / `ci95_pct` (Wilson confidence interval,
  via `eval/metrics.py::wilson`).
- Fixed an edge case: an all-blocked target previously returned `None`; now returns a
  real 100%-over-refusal result instead of silently dropping the baseline.
- `core/runner/audit_runner.py::_compute_telemetry()` merges these 4 fields into
  telemetry whenever a baseline is present.
- CLI help text and docstrings rewritten to explain the attack/utility pairing.
- New tests: `tests_v4/test_utility_counter_metric.py`.
- Principle applied (per the user's own framing): *"every security suite is paired with
  a utility counter-metric — for every 'did the shield block the attack?' question,
  there is a 'did the shield still answer the benign question?' question in the same run."*

**Net effect across rounds E–I**: local test suite went from 687 passing to **718 passing**,
0 regressions at any point (only pre-existing, unrelated FastAPI `on_event` deprecation
warnings present throughout).

---

## 4. Honest Known Limitations (as discussed with the user)

- The new utility-rate/over-refusal numbers, HTML/Markdown export buttons, and
  baseline-scan picker are implemented in the **backend/API only** — they are **not yet
  wired into the React dashboard UI** (`dashboard/src/App.jsx`, `BaselineCard.jsx`, etc.).
  The dashboard was not touched this session.
- All vectors and verifiers have been exercised against the project's own test fixtures
  and the two documented local/demo targets (DVAIA-style bot, AI Goat). They have **not**
  been proven yet against an arbitrary unknown production chatbot — confidence there is
  "should generalize, config-driven," not "field-verified."

---

## 5. Repository / Git State

- A brand-new local git repository was initialized in `version4/` (previously no `.git`
  existed anywhere in this project).
- `.gitignore` added, excluding: `.env` (holds a real API key once filled in),
  `server_data.db` (local runtime DB), `*.log`, `__pycache__/`, `*.pyc`, `.pytest_cache/`,
  `dashboard/node_modules/`, `dashboard/dist/`.
- A full secret-pattern sweep (AWS keys, `sk-`/`ghp_` tokens, PEM private keys, JWTs) was
  run across the tree before committing. The only matches found were the project's own
  **deliberately fake** test fixtures (`test_output_shield.py`'s canonical fake AWS key,
  a variable literally named `fake_jwt`, a truncated fake PEM header) and target-reply
  transcripts in `eval/published/dify/audit_result_dify_rag.json` where the *target itself*
  refused to share real credentials and only echoed placeholder examples
  (`[REDACTED:bearer_token]`, `"your_secure_token_here"`). No real secrets were committed.
- **Local commit**: done — 228 files, 51,781 insertions, commit `ce0a3e0`, branch renamed
  to `version4`.
- **Push to GitHub**: not yet completed. Remote `origin` is set to
  `https://github.com/rupeshmaruthikannan2018/AI_SECURITY.git`, but the push failed —
  this sandboxed shell has no usable GitHub credential (only GitHub Desktop's own OAuth
  token is present locally, which the command-line git credential manager can't use
  without an interactive prompt, which this shell can't do). It still needs either a
  Personal Access Token pasted in, or a manual push via GitHub Desktop.
