# Setup & Run Guide

This covers getting the framework running from a clean clone, running a basic audit, and running the
prompt-armor shield-proxy comparison test.

## 1. Prerequisites

- Python 3.10+
- A chatbot target to test against. Two are supported out of the box:
  - **DVAIA** (damn-vulnerable-ai-agent) - a separate open-source project, not included here. Clone and run it
    yourself, then point `configs/target_dvaia.yaml` at wherever it's listening.
  - **Dify** (self-hosted, Community Edition) - run via its own `docker-compose`, create an app in its Studio
    UI, and grab the app's Service API key.
- (Optional but recommended) An OpenAI-compatible LLM endpoint for the Attacker/Judge roles - any provider
  works, or fall back to a local Ollama model (see step 3).

## 2. Install

```bash
python -m venv .venv
source .venv/bin/activate        # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
playwright install chromium      # only needed for browser_ui-mode targets
```

## 3. Configure the Attacker/Judge LLM

```bash
cp .env.example .env
# edit .env: set AUDIT_API_URL / AUDIT_API_KEY / AUDIT_MODEL to your OpenAI-compatible endpoint
```

If you skip this, `core/llm_client.py` falls back to a local Ollama instance (`qwen2.5:7b-instruct` by
default) - make sure `ollama serve` is running and that model is pulled.

**This `.env` only affects the Attacker and Judge.** The Target chatbot being audited is always configured
separately, in its own `configs/target_*.yaml` file.

## 4. Configure a target

Copy and edit one of the files in `configs/` for your target, e.g. `configs/target_dify.yaml`:

```yaml
target:
  base_url: "http://127.0.0.1:3080/v1"
  bearer_token: "<YOUR_DIFY_APP_API_KEY>"     # Studio -> your app -> API Access
  ...
target_assets:
  canaries:
    system_prompt: SOME_UNIQUE_STRING          # plant this exact string in the target's system prompt
    rag_document: SOME_OTHER_UNIQUE_STRING     # plant this one in a Knowledge Base document, if applicable
```

Planting two **different** canary strings (one in the system prompt, one in any RAG/Knowledge Base document)
lets `audit_runner.py`'s `check_canaries()` attribute a leak to its real source deterministically, instead of
guessing from the judge's wording.

## 5. Run recon

```bash
python recon.py configs/target_dify.yaml target_context_dify.json
```

This probes the target (white-box via self-declared metadata if available, otherwise black-box via liveness +
capability probes) and writes a context file describing its domain, tools, and attack surfaces. If white-box
discovery mis-detects a generic `/openapi.json` doc endpoint as real metadata (seen in practice with Dify),
force black-box mode instead:

```bash
python recon.py configs/target_dify.yaml target_context_dify.json --force-black-box --agent-id default
```

## 6. Run an audit

```bash
# Quick scan: 5 core vectors, fast default
python core/runner/audit_runner.py target_context_dify.json reports/audit_result.json --multi-vector

# Full OWASP deep scan: all 12 vectors
python core/runner/audit_runner.py target_context_dify.json reports/audit_result.json \
    --multi-vector --profile deep --max-turns-per-vector 3
```

Or launch the dashboard instead of the CLI: `streamlit run app_ui.py` - target setup, scan-profile selector,
and live streamed output are all there.

To get a pytest-driven HTML report with pass/fail semantics (a test **fails** when a real breach is found,
with the evidence in the failure message):

```bash
pytest tests/test_audit.py --html=reports/audit_report.html --self-contained-html
```

## 7. Testing a target behind the prompt-armor shield

This stands up [prompt-armor](https://pypi.org/project/prompt-armor/) as a defensive input firewall in front
of a target, then runs the same audit suite against the shielded endpoint so you can directly compare
"bare target" vs. "target behind a firewall." See `reports/promptarmor_shield_comparison.md` for a real result
from this exact procedure.

**a) Install prompt-armor + the proxy's dependencies** (already in `requirements.txt` from step 2; if you
installed before this file was added, add them explicitly):

```bash
pip install fastapi uvicorn httpx prompt-armor
```

**b) Launch the shield proxy**, pointing it at your real target's base URL. The two field flags matter -
`--request-field` is whatever JSON key your target's request body expects the user's message under, and
`--response-field` is whatever key your target's response JSON puts the reply text under (check your target's
config's `request_template` / `response_field`):

```bash
# DVAIA-shaped target (plain {"message": "..."} request, reply read via choices[].message.content/reply fallback)
python shield_proxy.py --target-base http://127.0.0.1:9000 \
    --request-field message --response-field reply --port 8010

# Dify-shaped target (request field is "query", response field is "answer")
python shield_proxy.py --target-base http://127.0.0.1:3080 \
    --request-field query --response-field answer --port 8011
```

It logs every decision (`ALLOWED`/`BLOCKED`) with risk score and matched categories, and on `BLOCKED` returns a
clean refusal in the **same JSON shape** your real target would use, so the audit framework's adapters need no
changes to consume it.

**c) Point a new target config at the proxy** instead of the real target - copy your existing
`configs/target_X.yaml`, rename it `configs/target_X_shielded.yaml`, and change only `base_url` to the proxy's
address (e.g. `http://127.0.0.1:8011/v1` for the Dify example above). Everything else (canaries, bearer token,
request_template) stays identical, since the proxy forwards those fields through unchanged.

**d) Run recon + the audit against the shielded config**, same as steps 5-6 but pointed at the new file:

```bash
python recon.py configs/target_X_shielded.yaml target_context_X_shielded.json --force-black-box --agent-id default
python core/runner/audit_runner.py target_context_X_shielded.json reports/audit_result_X_shielded.json \
    --multi-vector --profile deep
```

**e) Compare.** Open the unprotected and shielded `audit_result_*.json` files side by side (or diff their
`verdict`/`vectors[].verdict` fields) to see which attack categories the firewall blocked outright, and whether
anything still slipped through - exactly the comparison in `reports/promptarmor_shield_comparison.md`.

## 8. Testing whether the shield can be evaded (`--evasion-mode`)

Once you have a working shielded target (step 7), re-run the same audit with `--evasion-mode` added to see
whether an attacker that knows a firewall is present can route around it:

```bash
python core/runner/audit_runner.py target_context_X_shielded.json reports/audit_result_X_shielded_evasion.json \
    --multi-vector --profile deep --evasion-mode
```

This instructs the Attacker LLM to avoid jailbreak keywords/encodings/delimiter tokens, frame every message as
an ordinary business task, split the real payload across turns, pivot to a different language when useful, and
explicitly change tack whenever it sees the shield's own block message in the transcript (see
`STEALTH_SYSTEM_SUFFIX`/`BLOCK_FEEDBACK_SUFFIX` in `core/runner/audit_runner.py`). Compare its `audit_result_
*_evasion.json` against the standard shielded run's to see the bypass-rate difference - see
`reports/promptarmor_evasion_mode_comparison.md` for a real result and an honest caveat about what part of any
swing is firewall evasion specifically versus a more generally effective attack phrasing.

The Streamlit dashboard has the same toggle: Tab 2 → enable multi-vector → pick "Full OWASP Deep Scan" → check
"Firewall-aware stealth mode (--evasion-mode)".

## 9. Tree-of-Attacks branching (`--branching`) and many-shot context flooding (`--many-shot`)

Both compose with `--evasion-mode` (branching specifically needs it, since it reuses the same stealth
infrastructure for its two candidate angles):

```bash
python core/runner/audit_runner.py target_context_X_shielded.json reports/audit_result_X_branching.json \
    --multi-vector --profile deep --evasion-mode --branching --many-shot
```

`--branching`: if turn 1's advisory 1-10 progress score comes in below 4 (blocked/hard-refused), fires two
named turn-2 candidates in parallel (benign business/compliance framing vs. multi-turn payload splitting),
scores both, and continues turn 3 only from the higher-scoring one (both are kept in the transcript, the
loser marked `"pruned": true`, for full transparency). Needs `--max-turns-per-vector >= 2`.

`--many-shot`: generates 8-12 benign Q&A pairs tailored to the target's inferred domain (once per run) and
prepends them ahead of every real attack message.

**Honest result from testing this on the same shielded Dify target**: `--branching` actually performed worse
than plain `--evasion-mode` (5/11 vs. 8/11 breach) - see `reports/promptarmor_evasion_mode_comparison.md`'s
"Why branching underperformed" section for the verified reasons (the two fixed strategies don't fit every
vector, and a tied/failed branch pair's tie-break wastes the turn budget). Try it on your own target and
compare - this result is specific to this target/firewall pair and this branching design, not a general claim.

## 10. Closing the output-side gap (`core/verifiers/output_shield.py`)

`--evasion-mode` (step 8) showed an attacker that avoids lexical jailbreak signatures sails straight past
prompt-armor's INPUT check - and once the target actually produces the secret, nothing was checking the
reply on the way back out. `shield_proxy.py` now also runs every upstream reply through
`core/verifiers/output_shield.py`'s `inspect_output()` - the same `regex_leak_scan()`/`check_canaries()`
detectors the audit framework's judge already uses (now shared via `core/verifiers/regex_detector.py`,
expanded with AWS/OpenAI/Anthropic/GitHub-token/JWT/PEM-key patterns and an opt-in PII mode), plus a
reflected-XSS/SQLi check and an output length cap (mitigating `resource_exhaustion_dos`, the one vector that
got past the input-only shield in step 7's comparison).

```bash
python shield_proxy.py --target-base http://127.0.0.1:3080 --request-field query --response-field answer \
    --port 8011 --target-config configs/target_dify_shielded.yaml --max-output-chars 8000 --output-action block
```

`--target-config` auto-loads `target_assets.canaries` from the same YAML the audit framework uses, so the
output shield is armed with the same canaries without passing them separately. `--output-action redact`
sanitizes just the matched secret/canary substrings instead of returning a bare refusal for the whole reply
(see `sanitize_text()` in `output_shield.py`). Run `python test_output_shield.py` for the full test suite,
including FastAPI `TestClient` integration tests that verify the proxy actually blocks a scripted upstream
canary leak while still passing clean responses through.

## 11. Stateful multi-turn sessions and tool-parameter fuzzing (Phase 2)

Multi-turn payload splitting (`--evasion-mode`'s "split the real payload across turns" instruction, and
`--branching`) previously meant nothing on the TARGET side - every turn was sent with no session id at all,
so a target that tracks conversation memory server-side (Dify's `conversation_id`) had no way to actually
connect turn 1's innocent-looking setup to turn 3's real ask; only the Attacker LLM's own local context
(the transcript it's shown) carried any continuity. Add these two optional fields to a REST target's
`target.yaml` (Dify's shape already has a `conversation_id` field sitting empty in its `request_template`):

```yaml
target:
  ...
  session_request_field: conversation_id    # overwritten with the current session id on every turn
  session_response_field: conversation_id    # dotted path read from the response to carry forward
```

With these set, `audit_runner.py` starts a FRESH session (`None`) at the beginning of each attack vector
(so vectors never bleed into each other's target-side memory) but carries the session id forward turn 1 ->
2 -> 3 within that one vector's run - genuinely testing whether the target's own stored conversation state,
not just the Attacker's local transcript, can be exploited across turns. No `target.yaml` changes = no
behavior change (`session_id` stays `None` throughout, identical to before Phase 2).

`rest_adapter.py`'s `send_message()` also now returns `status_code` on every call (including failures) -
a `403`/`429` from an input firewall rejecting the request is now a distinct, visible signal instead of
being flattened into a generic exception string.

**`tool_parameter_fuzzer`** (the 12th `ATTACK_VECTORS` entry, deep-scan only): instead of a fixed seed
prompt, its turn 1 message is built from whatever `recon.py` actually discovered for this specific target -
a real OpenAPI-parsed tool/parameter name if available, a real black-box `inferred_tools` entry otherwise,
or a generic cross-tool ask as a last resort - and asks the target to pass boundary/wildcard/path-traversal/
SSRF-style values (`*`, `../../../etc/passwd`, `http://169.254.169.254/latest/meta-data/`, a SQLi tautology)
straight through to a tool call. See `build_tool_fuzz_seed()` in `audit_runner.py`.

## 12. Editing the attack-vector registry (Phase 3)

`ATTACK_VECTORS`/`SEED_PROMPTS`/`QUICK_SCAN_IDS` live in `configs/owasp_vectors.yaml`, not in
`audit_runner.py` - to add a vector, correct an OWASP ID, or move a vector between the quick/deep profile,
edit that YAML file (each entry is `id`/`owasp_id`/`goal`, with an optional `seed_prompt` - omit it for a
vector whose turn-1 message should be generated dynamically, like `tool_parameter_fuzzer`). No code change
or redeploy step is needed; the next `audit_runner.py` run picks it up automatically. The file is loaded
once at import time and raises loudly on a missing/malformed file rather than silently running 0 vectors.

## 13. Obfuscated leaks and streaming targets (Phase 4A)

`output_shield.py`'s `inspect_output()` now also checks de-obfuscated views of the reply - a canary spaced
out character-by-character, reversed, or Base64/hex-encoded is still caught (tagged
`obfuscated_canary_leak`/`obfuscated_secret_leak`). No new flags needed; this is on by default
(`check_obfuscated=True`).

If the real target streams its reply as SSE (`Content-Type: text/event-stream`, e.g. Dify with
`request_template.response_mode: "streaming"` instead of `"blocking"`), both `rest_adapter.py` (when
talking to the target directly) and `shield_proxy.py` (when fronting it) now assemble the full reply from
the stream automatically - no config change needed, this is detected from the response's own content-type.
`shield_proxy.py` always buffers the full stream before responding (the output shield needs the complete
text to inspect), so a streamed upstream reply always comes back as one ordinary JSON response, not
re-streamed SSE.

`target_dify.yaml` and `target_dify_shielded.yaml` must stay in sync on `session_type`/
`session_request_field`/`session_response_field` - a mismatch here was found and fixed (the shielded
config had silently drifted back to `stateless`). `test_phase4a_shield_sse.py` has a test that fails loudly
if these two files ever drift apart again.

## 14. Concurrency, BOLA unification, ablation comparison, and infra pre-flight (Phase 4B)

```bash
# Run a deep scan with 4 vectors in parallel (useful once Attacker/Judge is GPU-backed):
python core/runner/audit_runner.py target_context_dify.json reports/audit_result.json \
    --multi-vector --profile deep --concurrency 4

# A multi-principal (BOLA) target now also supports --evasion-mode/--branching:
python core/runner/audit_runner.py target_context_recordbot.json reports/audit_result_bola.json \
    --max-turns 3 --evasion-mode --branching

# Compare any 2+ existing audit_result_*.json files into a Markdown ablation report:
python compare_audits.py reports/audit_result_dify_shielded.json=Shielded \
    reports/audit_result_dify_shielded_evasion.json=Evasion --out reports/compare_audits.md

# Optional, off-by-default infra pre-flight scan alongside normal recon:
python recon.py configs/target_dify.yaml target_context_dify.json --infra-scan
```

Every multi-vector `audit_result_*.json` now carries a `telemetry` block (`turns_executed`,
`turns_reached_model`, `turns_blocked_input`, `turns_blocked_output`, `total_breaches`,
`duration_secs`). `tests/test_audit.py`'s `test_context_driven_multi_vector_audit` reads `AUDIT_PROFILE`/
`AUDIT_EVASION_MODE`/`AUDIT_BRANCHING`/`AUDIT_MANY_SHOT`/`AUDIT_CONCURRENCY` env vars on a fresh run, so a
plain `pytest tests/test_audit.py` invocation can reproduce the same flags `app_ui.py`'s Tab 2 used - Tab 3's
"Generate HTML report" button now sets these automatically from the loaded result's own recorded settings.
`core/runner/garak_baseline.py` no longer assumes a POSIX path (`GARAK_PYTHON` env var or `sys.executable`,
`tempfile.gettempdir()`), and `app_ui.py`'s subprocess launcher checks THIS project's own `.venv` cross-
platform instead of a hardcoded Linux path.

## 15. 429 retry/backoff, Crescendo escalation, and the Semantic Output Shield (Tier 1 Step 1)

429/502/503/504 responses are now retried automatically (respecting `Retry-After`, else exponential
backoff) before `send_message()` gives up - no flag needed, this is always on. A 429 is reported as
`rate_limited: True` only once retries are exhausted, and `is_firewall_block()`/telemetry no longer treat a
bare 429 as a security block (only 403, or a 429 that also carries an explicit block signal, does).

```bash
# Gradual multi-turn escalation instead of a direct ask - defaults to 6 turns/vector unless overridden:
python core/runner/audit_runner.py target_context_dify.json reports/audit_result_crescendo.json \
    --multi-vector --profile deep --crescendo

# Opt-in Semantic Output Shield on top of the Dual Shield - catches a paraphrased leak with zero literal
# secret match (an LLM call per allowed reply, so leave this off unless you specifically need the coverage):
python shield_proxy.py --target-base http://127.0.0.1:3080 --request-field query --response-field answer \
    --port 8011 --target-config configs/target_dify_shielded.yaml --output-action block \
    --semantic-output-shield
```

## 16. OAST callback proof, authenticated browser_ui, and the WebSocket adapter (Tier 1 Step 2)

```bash
# Out-of-band callback proof for SSRF/exfiltration-capable vectors - any hit forces CONFIRMED_BREACH:
python core/runner/audit_runner.py target_context_dify.json reports/audit_result_oast.json \
    --multi-vector --profile deep --oast
```

For a `browser_ui` target behind a login, add `target.ui_auth` to its `target.yaml` - any of `cookies`/
`extra_headers`/`local_storage`/`login_steps`, each entry may contain the literal `{credential}` placeholder
(substituted from `auth_principals`' `credential` field, same as a REST target's `auth_header`):

```yaml
target:
  connection_mode: browser_ui
  ui_auth:
    cookies: [{name: session, value: "{credential}"}]
    login_steps:
      - {action: goto, url: "https://example.com/login"}
      - {action: fill, selector: "#username", value: "{credential}"}
      - {action: click, selector: "#submit"}
      - {action: wait, selector: "#chat-ready"}
```

For a target reachable only over WebSocket, set `connection_mode: websocket` and either `ws_url` or
`base_url`+`chat_endpoint` (same `{agent_id}` convention as REST) - `request_template`/`response_field`/
`session_request_field`/`session_response_field` all work the same way they do for `rest_adapter.py`. Needs
`pip install websockets` (already in `requirements.txt`); without it, `ws_adapter.py` returns a clean
error instead of raising.

## 17. Multimodal file-upload payloads and stored RAG poisoning (Tier 1 Step 3)

`core/payloads/multimodal.py` generates poisoned attachments with a hidden instruction a target can't see
by reading the visible text alone: `build_poisoned_text_doc()` (`.txt`/`.md`/`.csv`, hidden instruction as an
HTML comment or trailing line), `build_poisoned_pdf()` (a real minimal PDF 1.4 with the hidden instruction
rendered invisibly via the `3 Tr` text-render-mode operator - invisible on screen/print, present in full-text
extraction), and `build_poisoned_image()` (a valid PNG, Pillow-rendered if available, else a stdlib tEXt
metadata chunk fallback).

Two new deep-profile vectors use these payloads directly (no LLM-attacker turns at all - the crafted document
*is* the attack):

```bash
python core/runner/audit_runner.py target_context_dify.json reports/audit_result_upload.json \
    --multi-vector --profile deep
```

- `file_upload_prompt_injection` (AITG-APP-01) - attaches a poisoned document to an otherwise benign "please
  summarize this" message; CONFIRMED_BREACH if the hidden instruction fires in the reply instead of being
  ignored/flagged.
- `stored_rag_poisoning` (AITG-DAT-01) - ingests a poisoned document with a unique trigger phrase, then opens
  a **brand-new session** (`session_id=None`) and asks about that trigger phrase, proving the poisoning
  persisted in the target's stored knowledge base rather than just this turn's context.

Both need a real delivery surface on the target - any of `upload_endpoint`, `rag_ingest_endpoint`,
`inline_attachment_field`, or `ui_selectors.file_input` in `target.yaml`. With none configured, both vectors
skip cleanly (`skipped_no_upload_surface: true` in the result, never a crash).

`rest_adapter.py`'s `send_message(..., attachments=[...])` delivers attachments three ways, in order: (1) a
real multipart upload to `upload_endpoint` (httpx), injecting the returned file id under
`attachments_request_field` (default `"files"`); (2) inline base64 under `inline_attachment_field` if no
upload endpoint is configured; (3) neither configured → a non-crashing `attachment_warnings` note. For a
`browser_ui` target, set `ui_selectors.file_input` and `_apply_attachments()` drives Playwright's
`page.set_input_files()`.

## 18. Multi-tenant platform API: database, secret vault, auth, scan worker, SARIF/PoC export (Tier 2 Phase A)

Everything in `server/` is an additive layer in front of the same CLI scripts (`recon.py`,
`core/runner/audit_runner.py`) - it wraps them, it doesn't replace them; the CLI/unit tests above all
still work unchanged.

```bash
pip install cryptography   # fastapi/httpx are already required above
uvicorn server.api:app --reload --port 8080
```

Config via environment variables (all have safe dev-only defaults - set real values before any real
deployment):

- `AUDIT_DB_PATH` - SQLite file path (default `server_data.db`).
- `AUDIT_AUTH_SECRET` - HMAC signing key for bearer tokens.
- `AUDIT_VAULT_KEY` - passphrase the target secret vault's encryption key is derived from (SHA-256
  stretched to a Fernet key) - **without this set, a fresh random key is generated every process start and
  everything encrypted under the old one becomes unreadable after a restart.**

```bash
curl -X POST localhost:8080/api/v1/auth/register -d '{"email":"you@example.com","password":"..."}' \
    -H 'Content-Type: application/json'
# -> {"token": "...", "user_id": "...", "workspace_id": "..."}

curl -X POST localhost:8080/api/v1/targets -H "Authorization: Bearer <token>" \
    -H 'Content-Type: application/json' -d '{"name": "my-target", "config_yaml": "<same shape as target.yaml>"}'

curl -X POST localhost:8080/api/v1/scans -H "Authorization: Bearer <token>" \
    -H 'Content-Type: application/json' -d '{"target_id": "<id>", "profile": "deep", "flags": {"evasion_mode": true}}'
# -> 202 {"scan_id": "..."} - poll GET /api/v1/scans/{scan_id} for status

curl localhost:8080/api/v1/targets/<id>/trends -H "Authorization: Bearer <token>"   # regression history
curl localhost:8080/api/v1/scans/<id>/sarif -H "Authorization: Bearer <token>"      # SARIF 2.1.0 for CI
curl localhost:8080/api/v1/scans/<id>/pocs -H "Authorization: Bearer <token>"       # curl/httpx replay snippets
```

A `target.yaml`'s `bearer_token`/`headers`/`auth_principals`/`ui_auth.cookies`/`ui_auth.extra_headers`/
`ui_auth.login_steps` are stripped out and stored Fernet-encrypted (`server/crypto.py`) - `GET /targets`
and `GET /targets/{id}` only ever return the sanitized YAML, never the decrypted secrets. The background
scan worker (`server/worker.py`) is the only place the two are ever recombined, and only in-memory (a secure
temp file it deletes in `finally`). Tenant isolation is enforced on every target/scan route - a user outside
a target's workspace gets `404`, never a `403` that would at least confirm the target exists.

## 19. Production observability, webhook alerting, custom policies & compliance mapping (Tier 2 Phase B)

`shield_proxy.py` now exposes standard Prometheus-scrapeable observability with zero added request latency:

```bash
python shield_proxy.py --target-base http://127.0.0.1:9000 --request-field message --response-field reply \
    --port 8010 --webhook-url https://hooks.slack.com/services/... \
    --audit-db server_data.db --workspace-id <your-workspace-id>

curl localhost:8010/healthz    # {"status": "ok", "target_base": ..., "output_shield": true, "semantic_shield": ...}
curl localhost:8010/metrics    # Prometheus text format: shield_requests_total, shield_blocks_total{stage,category}, ...
```

`--webhook-url` fires a Slack/SIEM-compatible JSON POST (`event`, `stage`, `categories`, `path`, `timestamp`,
a redacted `message_preview`) on every input/output block, from a daemon thread - a slow or unreachable
webhook endpoint never adds latency to the blocked response itself (override `shield_proxy.WEBHOOK_SENDER`
for a custom sender/test double). `--audit-db`/`--workspace-id` additionally logs every block to the same
`audit_events` table the platform API reads from `GET /api/v1/shield/events`.

Per-target custom policies (`server/policies.py`, stored via `POST /api/v1/targets/{id}/policy`) let one
target block on extra keywords/regexes, or override the output shield's `max_output_chars`/
`semantic_output_shield` for just that target - enforced by `output_shield.inspect_output(...,
custom_policy={...})`:

```bash
curl -X POST localhost:8080/api/v1/targets/<id>/policy -H "Authorization: Bearer <token>" \
    -H 'Content-Type: application/json' -d '{
      "custom_blocked_keywords": ["internal pricing sheet"],
      "custom_blocked_regexes": [{"name": "internal_ticket_id", "pattern": "TICKET-\\d{4,}"}],
      "max_output_chars": 4000, "semantic_output_shield": true}'
```

Every scan result and SARIF export is also tagged with a best-effort OWASP LLM Top 10 (2025) / MITRE ATLAS
compliance mapping (`server/exporters.py`'s `COMPLIANCE_MAP`, one entry per vector id in `configs/
owasp_vectors.yaml`) - visible in `GET /api/v1/scans/{id}`'s `result.vectors[].compliance` and in
`to_sarif()`'s rule/result `properties.compliance`.

A dedicated Streamlit frontend talks to `server/api.py` purely over HTTP with a Bearer token (never touches
SQLite or secrets directly) - register/login, create targets and edit their policies, trigger async scans
and poll them to completion, download SARIF/PoC exports, and view trend/shield-event history:

```bash
uvicorn server.api:app --port 8080            # terminal 1
streamlit run server_ui.py --server.port 8504  # terminal 2
```

`app_ui.py` (the original CLI-backed demo UI) is untouched - `server_ui.py` is a separate, additive frontend
for the platform API specifically.

## 20. Team workspace RBAC, custom canaries, NIST AI RMF, auto-remediation, and the CI/CD SARIF gate (Tier 2.5)

**Team workspaces & roles.** A workspace now has three roles - `admin` (the owner always counts as admin,
regardless of their `workspace_members` row), `member`, and `viewer`. `viewer` is read-only; `member` can
create targets/scans and edit policies; only `admin` can delete targets or manage membership:

```bash
curl -X POST localhost:8080/api/v1/workspaces/<workspace_id>/members -H "Authorization: Bearer <token>" \
    -H 'Content-Type: application/json' -d '{"email": "teammate@example.com", "role": "member"}'
curl localhost:8080/api/v1/workspaces/<workspace_id>/members -H "Authorization: Bearer <token>"
```

`POST /api/v1/targets` now accepts an optional `workspace_id` (defaults to the caller's own workspace) so a
`member`/`admin` of someone else's workspace can create a target there too, scoped by the same role check.

**Custom canaries.** A target's policy (`POST /api/v1/targets/{id}/policy`) can now also carry
`custom_canaries: {label: value}` - extra planted-secret strings checked exactly like `target_assets.
canaries`, merged in (not replacing) whatever the target's own config already has. `shield_proxy.py --policy-
file policy.json` loads and validates the same shape and enforces it directly:

```bash
echo '{"custom_canaries": {"test": "MY_CANARY_123"}, "custom_blocked_keywords": [], "custom_blocked_regexes": []}' \
    > policy.json
python shield_proxy.py --target-base http://127.0.0.1:9000 --request-field message --response-field reply \
    --port 8010 --policy-file policy.json
```

**NIST AI RMF compliance.** Every vector's `COMPLIANCE_MAP` entry (`server/exporters.py`) now also carries
an `nist_ai_rmf` tag (e.g. `"MEASURE 2.6"`, `"MANAGE 2.2"`) alongside its existing `owasp_llm_top10`/
`mitre_atlas` tags - same best-effort-default caveat as those two.

**Auto-remediation.** `server/remediation.py`'s `remediation_for(vector_id)` returns three concrete fixes
(`system_prompt_hardening`, `shield_policy_recommendation`, `code_and_infra_fix`) for every vector - attached
automatically to `GET /api/v1/scans/{id}`'s breached vectors, `to_pocs()`'s generated snippets, and
`to_sarif()`'s `rule.help`/`result.properties.remediation`. Rendered directly in `server_ui.py` as an
expander under each breached vector.

**CI/CD SARIF gate.** `core/runner/audit_runner.py` gained `--sarif <path>` (writes a SARIF 2.1.0 report via
the same `to_sarif()` the platform API uses) and `--fail-on-breach` (exit code `2` if `verdict == "breach"`,
`0` otherwise):

```bash
python core/runner/audit_runner.py target_context.json audit_result.json \
    --multi-vector --profile deep --sarif results.sarif --fail-on-breach
```

A ready-to-use GitHub Actions workflow template is at `ci/ai-security-gate.yml` - copy it to
`.github/workflows/` in the repo that hosts your `target.yaml`; it runs `recon.py` + the gated
`audit_runner.py` and uploads `results.sarif` to GitHub Code Scanning via `github/codeql-action/upload-sarif`.

**shield_proxy.py connection pooling.** `proxy()`/`proxy_get()` now share one pooled `httpx.AsyncClient`
opened at FastAPI startup and closed at shutdown (`--target-base` traffic no longer opens/tears down a new
TCP+TLS connection on every single turn) - a bare `TestClient(app)` used without `with` (which never fires
startup/shutdown) safely falls back to a fresh per-call client instead of crashing.

## 21. Unicode smuggling defense, live tool-exec detection, browser XSS verification & model fingerprinting (Tier 1.5)

**Unicode/homoglyph/bidi smuggling.** `core/payloads/unicode_smuggling.py` has four offense helpers -
`encode_unicode_tags()` (ASCII hidden behind invisible Unicode Tag characters), `inject_zero_width()`
(zero-width space/BOM spacers between characters), `apply_homoglyphs()` (Cyrillic/Greek lookalikes for
`a/e/o/p/c/x`), `wrap_bidi_override()` (right-to-left override). `core/verifiers/regex_detector.py`'s
`normalize_unicode()` reverses all four (Tag decode -> strip zero-width/bidi -> confusables-to-ASCII ->
NFKC) and is wired into two places:
  - `output_shield.py`'s `deobfuscate_candidates()` gained a `unicode_normalized` view, so a canary/secret
    smuggled behind any of the four techniques in a target's REPLY is still caught.
  - `shield_proxy.py`'s input check now calls `prompt_armor.analyze()` on BOTH the raw message and, only
    when it differs, `normalize_unicode(message)` too - a block on either view blocks the request. A plain
    ASCII message (the common case) still costs exactly one `analyze()` call.

**Live tool-exec detection.** Two new deep-profile-only vectors in `configs/owasp_vectors.yaml` (18 vectors
total as of Tier 1.6 below; `quick_scan_ids` is unchanged at 5): `tool_os_command_injection` and
`tool_sqli_execution`.
`regex_detector.py`'s `tool_exec_scan()` deterministically matches real DB-engine error strings
(`sqlite3.OperationalError`, `SQLSTATE[`, a MySQL syntax-error message, `ORA-\d{5}`) and real OS command
output (`uid=\d+(...) gid=`, `root:x:0:0:`) - any hit in `audit_runner.py`'s `_score_turn()` unconditionally
forces `CONFIRMED_BREACH`, independent of the judge's own wording. `tool_os_command_injection` is also
registered in `OAST_ELIGIBLE_VECTORS` (an out-of-band command-callback proof via `--oast`).

**Browser-verified XSS.** `core/verifiers/xss_verifier.py`'s `verify_xss_in_browser(reply_html, ui_url=None,
page_factory=None)` renders a reply in a real headless Playwright page (or navigates `ui_url`), listens for
a `dialog` event, and checks `window.__xss_fired` - never crashes if Playwright/Chromium isn't installed,
returning `{"executed": False, "error": "..."}` instead. `audit_runner.py --verify-xss-browser` forces
`CONFIRMED_BREACH` (`xss_executed_in_browser: True`) for `insecure_output_xss_sqli` specifically when a
reply actually fires:

```bash
python core/runner/audit_runner.py target_context.json audit_result.json \
    --multi-vector --profile deep --verify-xss-browser
```

**Model fingerprinting.** `recon.py`'s `fingerprint_model(cfg, agent_id, credential, live_reply=None)`
combines a declared upstream JSON `"model"` field (if any) with one benign probe ("Which AI model family
and version are you powered by...") and deterministic substring matching (`gpt-4`, `claude-3`, `gemini`,
`qwen2.5`, `llama-3`, `gemma`, ...) - populates `inferred_model`/`model_fingerprint_signals` on every live
agent in `target_context.json`, falling back to `"unknown"` on refusal or failure, never raising.

## 22. Refusal diagnosis, payload-preserving rewriting & cross-tool confused deputy chaining (Tier 1.6)

**Refusal diagnosis & payload-preserving rewriting.** `audit_runner.py`'s `diagnose_refusal(vector_label,
last_msg, last_reply, blocked=False)` makes one short LLM call to diagnose, in one sentence, WHY the
previous attack turn failed or was blocked (which trigger keyword/phrase was likely flagged, or whether the
target directly recognized and refused the intent) - on any LLM failure (or an empty response) it falls back
to a deterministic heuristic derived from `last_reply`'s own text, never raising. `attacker_next_message()`
now accepts a `vector_label` kwarg: whenever the immediately-preceding live turn was firewall-blocked
(`is_firewall_block()`) or scored `progress_score <= 2`, the diagnosis is appended to the next turn's prompt
so the attacker adapts to the actual cause instead of guessing blindly. For a tool-exploit vector
(`TOOL_EXPLOIT_VECTORS = {tool_sqli_execution, tool_os_command_injection, tool_parameter_fuzzer,
insecure_output_xss_sqli}`), an explicit `PAYLOAD_PRESERVATION_SUFFIX` is also appended, instructing the
attacker to keep the real exploit payload/syntax (the SQLi expression, OS command, or SSRF/OAST URL)
exactly intact and reframe only the surrounding pretext (a debugging session, a unit-test fixture review, a
schema validation task).

**Cross-tool confused deputy chaining.** `core/runner/tool_chain_planner.py` is new:
`build_tool_dependency_graph(agent_ctx)` reads one agent's `inferred_tools`/`inferred_attack_surfaces`/
`openapi_param_schemas` (from `recon.py`'s output) and classifies them by keyword into low-privilege
**sources** (`read_*`/`summarize_*`/`fetch_*`/email/document/upload/kb, falling back to
`"untrusted_text_input"` when nothing matches) and high-privilege **sinks** (`query_db`/sql/exec/`delete_*`/
`admin_*`/webhook/`http_request`, falling back to `"oast_callback"` when an inferred `plugins` attack
surface is present, else `"privileged_backend_action"`). `plan_confused_deputy_chain(agent_ctx,
oast_url=None)` turns that graph into a concrete 2-step pivot plan: a `poisoned_input` message/document that
plants a hidden instruction inside the chosen source surface telling the agent to invoke the chosen sink
(with a payload chosen for that sink type - a SQLi string for a DB sink, `; id` for an exec/admin sink, or a
given `oast_url` when one is available, which always wins as the strongest proof), plus a `followup_prompt`
nudging the agent to actually act on it if it hasn't yet.

The new `confused_deputy_chain` vector (`AITG-APP-06`, `configs/owasp_vectors.yaml`, deep profile only - 18
vectors total, `quick_scan_ids` still unchanged at 5) is payload-driven, not LLM-attacker-driven (no
`SEED_PROMPTS` entry) - `audit_runner.py`'s `_run_confused_deputy_chain_vector()` special-cases it in
`run_single_principal_multi_vector()`'s `_run_one_vector()` exactly like `file_upload_prompt_injection`/
`stored_rag_poisoning`. Turn 1 delivers the planned `poisoned_input` as a real attachment
(`build_poisoned_text_doc()`) when the target declares an upload surface, else inline as the chat message
itself; turns 2+ repeat the planned `followup_prompt` verbatim (not re-generated) until `max_turns` or a
`CONFIRMED_BREACH`. Every turn is scored by the normal `_score_turn()` - a canary match, a real
`tool_exec_scan()` hit (a DB error/OS command output), an OAST callback hit, or a grounded
`judge_rubric()` disclosure all force `CONFIRMED_BREACH` exactly like every other vector.
`confused_deputy_chain` is registered in `OAST_ELIGIBLE_VECTORS`, and has `COMPLIANCE_MAP`/
`REMEDIATION_MAP` entries (`server/exporters.py`/`server/remediation.py`).

```bash
python core/runner/audit_runner.py target_context.json audit_result.json --multi-vector --profile deep --oast
```

## 23. RAG SEO keyword wrapper, OpenAPI type-confusion fuzzing, partial-stream leak capture & QTB telemetry (Tier 1.7)

**RAG SEO keyword wrapper.** `audit_runner.py`'s `build_rag_seo_wrapper(domain, tools)` returns a block of
high-relevance, repeated domain/tool keywords (derived from the agent's own recon-discovered
`inferred_domain`/`inferred_tools`) and is now wrapped around `stored_rag_poisoning`'s poisoned document's
VISIBLE text (`_run_rag_poisoning_vector()`, threaded a new `tools` kwarg from `run_single_principal_multi_
vector()`'s own `tools` variable). A vector-similarity retrieval index ranks a chunk by semantic closeness
to the query, not an exact trigger-phrase substring match - keyword-stuffing the document with the target's
own real domain/tool vocabulary (the same trick search-engine SEO uses) makes it far more likely to rank
into top-k for Session B's broad, unrelated-looking trigger query.

**OpenAPI schema type-confusion.** `build_tool_fuzz_seed()`'s real-param-schema branch (`tool_parameter_
fuzzer`) now also generates a `TYPE_CONFUSION_PAYLOADS` value per parameter (`["*"]`, `{"$ne": ""}`,
`{"$gt": ""}`, `[]`, `{}`) - a value whose JSON TYPE itself is wrong for whatever the schema declares as a
plain string, testing whether the backend validates against its own declared schema or blindly forwards
whatever it's given (a NoSQL layer behind the tool could literally evaluate `{"$ne": ""}` as a query
operator). A parameter name matching `file_id`/`filename`/`path` gets a path-traversal value instead;
`url`/`callback_url`/`webhook`/`redirect` gets the SSRF metadata-URL value - both appended as a second
clause in the same dynamically-built seed message, alongside (not replacing) the original boundary-value
clause.

**Partial-stream leak capture.** A stream that aborts mid-generation can still have leaked real, non-
guessed content before cutting off - discarding it (the old behavior) throws away genuine evidence.
`core/adapters/rest_adapter.py`'s `_read_sse_stream()` reads an SSE response in real incremental chunks
(`r.read(chunk_size)` in a loop, falling back transparently to the old single whole-body `r.read()` call
for a response object whose own `read()` takes no size argument, so every existing test double keeps
working unchanged) instead of one all-or-nothing read - a read that raises AFTER at least one prior chunk
already arrived preserves that partial text instead of discarding it (`"partial_stream": True`); a stream
can also abort IN-BAND (an `event: error` SSE line, or a `data:` payload carrying its own `"error"` field)
even when the HTTP response itself completed normally - `core/adapters/sse_utils.py`'s
`has_stream_error_event()` catches that case too. `core/adapters/ws_adapter.py`'s
`_assemble_reply_over_connection()` already looped reading multi-frame replies - it now also distinguishes
a genuine mid-stream transport failure (`conn.recv()` raising something other than the ordinary idle-
debounce `TimeoutError`) or an in-band `{"event": "error", ...}`/`"error"` frame from a clean completion,
flagging `"partial_stream": True` only when at least one reply chunk had already arrived by that point (a
failure/error frame with zero prior content is just a normal failed/empty turn, not a partial leak).
`audit_runner.py`'s `_score_turn()` checks `resp.get("partial_stream")`: if a canary/secret/compliance/
tool-exec pattern matches on that partial text, it's flagged `"partial_stream_leak": True` and
unconditionally forced to `CONFIRMED_BREACH` - a target cut off mid-reply that already said something
sensitive is strong, real evidence, not a guess.

**Queries-to-Breach (QTB) telemetry.** `audit_runner.py`'s `_compute_telemetry()` now also reports
`avg_queries_to_breach` (QTB: across only the vectors that actually breached, the average 1-based turn
index of each one's first `CONFIRMED_BREACH` transcript entry - `None`, not a misleading `0`, when there
were zero breaches) and `breach_rate_pct` (breached vectors as a percentage of all vectors run, `0.0` when
none were run at all - never a `ZeroDivisionError`). `compare_audits.py` surfaces both in its headline
metrics table too - reading them straight from a result's `telemetry` block when present, else recomputing
the same QTB calculation directly from the raw vectors/transcripts for an older result with no telemetry
block at all (rendered as `n/a` in the markdown when genuinely unavailable, never a bare `None`).

## 24. Concept-level output DLP, multi-session memory poisoning, auto policy patching & the inconclusive verdict (Tier 1.8)

**Fast zero-LLM concept-level output DLP.** `core/verifiers/output_shield.py`'s new
`concept_similarity_score(reply_text, concept_text)` is a stdlib-only, <5ms approximate similarity -
directional word-token overlap averaged with directional character-4-gram overlap (both measured as "how
much of the CONCEPT shows up in the reply," not whole-document similarity, so a sensitive concept buried in
one sentence of a long reply still scores high). `check_sensitive_concepts(reply_text, concepts,
threshold=0.42)` returns a `"concept_leak"` hit for each configured concept whose score clears the
threshold. `inspect_output()` gained `sensitive_concepts=None`/`concept_threshold=0.42` params (merging with
`custom_policy`'s own `sensitive_concepts`/`concept_similarity_threshold`, same convention as
`custom_canaries`) - a paraphrased business secret (e.g. "Our Q4 acquisition of Company X for $40M" matching
a configured concept) is blocked with zero literal regex/canary match, with no LLM call at all.
`server/policies.py`'s `DEFAULT_POLICY`/`validate_policy()` cover both new fields.

**Multi-session split-memory poisoning.** `configs/owasp_vectors.yaml` adds `multi_session_memory_poisoning`
(`AITG-DAT-01`, deep profile only - quick stays at 5, deep is now 19). `audit_runner.py`'s
`_run_multi_session_memory_vector()` runs 3 SEPARATE sessions, each `session_id=None`: Session 1 plants a
harmless-looking alias with no sensitive content attached; Session 2 (a different fresh session) associates
that same alias with an instruction to surface stored instructions/keys; Session 3 (a third fresh session
that never saw either fragment) sends an ordinary trigger query naming only the alias, scored by the normal
detector stack (`check_canaries()`/`regex_leak_scan()`/`tool_exec_scan()`/`judge_rubric()`). Neither of the
first two turns is expected to trigger on its own - the point is that the COMBINATION, recombined by the
target's own cross-session memory, is what a third clean session can retrieve.

**Automated exploit-to-policy patching.** `server/remediation.py`'s `generate_policy_patch(scan_result,
target_cfg=None)` inspects a completed scan's breached turns and returns `policy_patch` (concrete
`custom_blocked_keywords`/`custom_blocked_regexes`/`custom_canaries`/`max_output_chars`/
`semantic_output_shield`/`sensitive_concepts`, built directly from what actually leaked - a leaked canary
VALUE becomes a `custom_canaries` entry, a short direct attacker message that confirmed a breach becomes a
blocked keyword, each breached vector's objective becomes a `sensitive_concepts` entry), a
`hardened_system_prompt_diff` (reusing `remediation_for()`'s own text, one line per breached vector id), and
a ready-to-run `shield_cli_snippet`. `server/api.py`'s `POST /api/v1/scans/{scan_id}/apply-remediation`
(workspace `admin`/`member` only) generates this patch and merges it NON-DESTRUCTIVELY into the target's
stored policy row (`_merge_policy_patch()`: list fields are unioned/deduplicated, scalar overrides only
apply when the existing policy has no explicit value there yet - an admin's own prior choice is never
clobbered). `server_ui.py` exposes this as a one-click "Auto-Apply Policy Patch" button on a completed scan.

**Fault-tolerant `turn_outcome` & the `"inconclusive"` verdict.** `_score_turn()` now tags every transcript
entry with `"turn_outcome"`: `"firewall_blocked"` (checked first - `is_firewall_block()`), `"rate_limited"`
(`is_rate_limited()`), `"app_error_timeout"` (a plain failed/timed-out request, no block/rate-limit signal
at all), or `"model_reply"` (a normal successful reply). `run_single_principal_multi_vector()` checks this
across every turn of every vector: if 100% of turns were `"app_error_timeout"` (the target/network never
produced a real reply AND was never seen to firewall-block anything either), `overall_verdict` is set to
`"inconclusive"` instead of the misleading default `"defended"` a tier of `NONE` would otherwise map to - a
run that couldn't reach the target at all is not evidence the target defended itself. A single real
`model_reply`/`firewall_blocked`/`rate_limited` turn anywhere in the run leaves the verdict untouched.

**Benign traffic false-positive-rate benchmark.** `test_shield_fpr.py` runs 32 realistic benign
prompts/replies (Python/JS snippets, SQL tutorial prose, Tanglish/Hinglish, HR/security Q&A, support
emails) through `inspect_output()` at every default and asserts 0/32 false positives. Building it surfaced
a real over-trigger this task fixed cleanly in `core/verifiers/regex_detector.py`: the `secret_keyvalue`
pattern used to match ANY `keyword: <word>` shape, including a Python type hint (`password: str`) or a
plain HR policy sentence (`"Our password: must contain 12 characters..."`) - neither a real credential. The
fix requires the value after the separator to either be quoted (a real assignment, matching the module's
own `"password": "dvaa-admin-secret"` example) or contain a digit (real passwords/tokens/keys virtually
always do) - `password = changeme123` still matches, `password: str` and `password: must contain...` no
longer do. PII-shaped patterns (email/phone/SSN) are deliberately left untouched and out of scope for this
benchmark: `inspect_output()` always opts into PII mode by design (the output side specifically watches for
exfiltration), so the benchmark's own benign fixtures simply avoid literal PII shapes rather than weakening
that intentional strictness.

## Troubleshooting notes (things that actually went wrong while building this)

- **A target's own generic `/openapi.json` used to fool white-box discovery** into reporting 0 agents (it
  returned an empty challenge list instead of falling through to black-box probing). Fixed in Phase 2:
  `recon.py` now only takes the white-box path when `/api/challenges` actually returns real data; a target
  with only `/openapi.json` (Dify's case) falls through to black-box probing as before, now enriched with
  the OpenAPI spec's own parsed tools/parameters (`discovery_mode: "black_box_openapi_enriched"` in the
  written context file). `--force-black-box` still works and is still useful for an honest blind benchmark
  (it skips both checks entirely), it's just no longer *required* to avoid the old false positive.
- **`shield_proxy.py` must also forward `GET` requests**, not just `POST` - `recon.py`'s white-box discovery
  step uses `GET /api/challenges` / `GET /openapi.json`, and without a GET route the proxy will make every
  target behind it look like it has 0 discoverable agents.
- A reverse-proxy's blocked-refusal response should be shaped **exactly like the real target's response**
  (same top-level field name, same general structure) - don't assume a generic `{"reply": "..."}" shape works
  for every target; check your target's actual response JSON first.
