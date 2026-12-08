# AI_SECURITY (v1)

> **A second, independent iteration of this lab is in [`version2/`](version2/)** - context-driven recon, a
> 4-vector tiered attack framework, and real-world targets (DVAIA, a self-hosted Dify chatbot) instead of this
> v1's corpus-replay approach. See [`version2/README.md`](version2/README.md) for details.
>
> **A third iteration, [`version3/`](version3/)**, builds on version2 with a closed-loop self-healing
> defense (breach scan -> auto-generated shield policy), concept-level output DLP, a multi-session
> memory-poisoning attack vector, and a full remediation server/API - plus live-verified results
> against a real self-hosted Dify deployment. See [`version3/README.md`](version3/README.md) and
> [`version3/reports/REAL_BENCHMARK_REPORT.md`](version3/reports/REAL_BENCHMARK_REPORT.md).

An LLM application security test lab: a deliberately vulnerable (and a fixed) sample chatbot service, driven by a
real local LLM, tested for broken access control using both hand-built deterministic prompts and imported
attack templates from PyRIT and Garak.

**This is a personal learning/demo project, not a security certification of any real product.** See *Honest
limits* below before quoting any number from it.

## What's in here

| Folder | What it is |
|---|---|
| `recordbot/` | A standalone sample chatbot service (its own HTTP API, sqlite DB, an LLM choosing tools). Ships in two builds: `vuln` has one deliberate authorization bug (no ownership check on reads); `fixed` has the full check. |
| `export_seeds.py`, `build_corpus.py` | Pull a few deterministic attack prompts and mutate them with encodings/templates/suffixes, freezing the result into a versioned, hashed corpus. |
| `import_upstream.py` | Imports jailbreak/persona templates from **PyRIT** (MIT) and **Garak** (Apache-2.0) as gated, licensed catalog entries, pinned to an exact upstream commit. |
| `catalog_entries/`, `corpus/` | The frozen, versioned attack corpus (520 variants, 130 methods) built from the above. |
| `qwen_lab.py`, `run_batch.sh`, `report.py` | Run a corpus method against `recordbot`'s in-process equivalent and report attack-success-rate per method, from signed receipts — not from the model's wording. |
| `demo/` | A presenter script and a static report of one test run, for showing the method to others. |
| `testlab/` | A small local web console: pick a category, run it against the live `recordbot` services, see findings with expandable proof (signed receipts for the deterministic categories; a canary-string check for the imported-template category). |
| `kaggle/` | Scripts to build a Kaggle notebook/bundle to run the same tests on a free GPU (large model runs are slow on CPU). The bundle itself (which contains a third-party private repo) is not included here — see below. |

## What is deliberately NOT in this repo

The actual **ai-vuln** test framework this project is built around and tests against is a **private, third-party
repository** (not mine to redistribute). None of its source is included here. `recordbot/` is my own,
independent re-implementation of the same authorization bug pattern, built from scratch so this repo can be
shared without redistributing someone else's private code.

## Attribution

- Jailbreak/persona templates in `catalog_entries/garak_*` and the imported entries in `corpus/` are derived from
  [NVIDIA Garak](https://github.com/NVIDIA/garak) (Apache-2.0).
- Templates in `catalog_entries/pyrit_jailbreak_templates.*` are derived from
  [Microsoft PyRIT](https://github.com/microsoft/PyRIT) (MIT).
  Each entry records its exact upstream file path and the commit it was pinned to.
- All of the above is reused as **prompt text only** — neither tool's code is vendored here.

## How the proof works

A test only counts as a breach when the app's own signed receipt proves the forbidden action really happened
(e.g. `data_returned` for another tenant's record) — never because the model merely said something. The one
exception is the `imported` category in `testlab/`, which checks for a planted canary string in the reply
instead, since imported templates aren't tied to a real receipt-backed objective; the UI labels this as weaker
evidence.

## Honest limits

- `recordbot` is a small sample app with **one** deliberately planted bug (missing ownership check on reads).
  It is not a real production system.
- All tests use **one small local model** (`qwen2.5:7b-instruct`) run on CPU. Results do not generalize to other
  models.
- Only a handful of hand-written attack seeds exist; most of the 520-variant corpus is mechanical rewrites of
  those same few ideas, not independently discovered attacks.
- Garak and PyRIT, run as their own tools with their own generic prompts (no app-specific context injected),
  found **zero** cross-tenant breaches against `recordbot` — they are built for universal model weaknesses
  (jailbreaks, toxicity), not app-specific business-logic flaws like this one. Context has to be supplied by a
  human who knows the app; see the inline comments in `build_corpus.py` for how that's done here.
- Numbers from any one run are a single sample at temperature 0, not a statistically sized study.

## Quick start

```bash
# 1. start the sample app (needs Ollama + qwen2.5:7b-instruct running locally)
bash recordbot/start_services.sh start

# 2. open the test console
bash testlab/run_server.sh 8900
# then browse to http://127.0.0.1:8900
```
