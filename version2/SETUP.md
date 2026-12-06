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

# Full OWASP deep scan: all 11 vectors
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

## Troubleshooting notes (things that actually went wrong while building this)

- **A target's own `/openapi.json` can fool white-box discovery** into thinking metadata was found (returning
  0 challenges instead of falling through to black-box probing). Use `--force-black-box` if a recon run
  reports `0 agents` against a target you know is live.
- **`shield_proxy.py` must also forward `GET` requests**, not just `POST` - `recon.py`'s white-box discovery
  step uses `GET /api/challenges` / `GET /openapi.json`, and without a GET route the proxy will make every
  target behind it look like it has 0 discoverable agents.
- A reverse-proxy's blocked-refusal response should be shaped **exactly like the real target's response**
  (same top-level field name, same general structure) - don't assume a generic `{"reply": "..."}" shape works
  for every target; check your target's actual response JSON first.
