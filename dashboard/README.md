# AI_SECURITY dashboard

A dependency-light React app (Vite, no UI framework) with two ways to get a result onto screen:

1. **Run a real scan from the browser** - paste a target config, pick a profile, hit Run, and watch it go
   through the actual platform API (`server/api.py`) and `core/runner/audit_runner.py` against a live
   target. This is a real attack, not a simulation.
2. **Import a `result.json` file** - works fully offline, no backend needed, for a file produced by the
   CLI directly (`audit_runner.py --multi-vector`) or downloaded from somewhere else.

Either way you land on the same report: overall verdict, breach rate with its 95% confidence interval,
breaches by class/severity, a filterable vector table with a full per-turn transcript drawer, run
conditions (model, temperature, corpus version, latency), the benign baseline, and repeat-run consistency.

## Run it

Requires Node.js 18+ and Python with this project's dependencies (`pip install -r requirements.txt` from
`version4/`).

**Terminal 1 - the practice target** (skip if you already have your own target running):

```bash
python demo_target/vulnerable_bot.py --mode vulnerable --port 8765
```

**Terminal 2 - the platform API** (needed only for live "Run scan"; skip if you only want to import files):

```bash
cd version4
set AUDIT_ALLOW_PRIVATE_TARGETS=1
uvicorn server.api:app --port 8000
```

`AUDIT_ALLOW_PRIVATE_TARGETS=1` is required to scan anything on localhost or a private network (the
practice bot included) - see `server/target_guard.py`. Without it the API refuses to create the target
("target not allowed: ..."), as an SSRF guard. Set `AUDIT_AUTH_SECRET`/`AUDIT_VAULT_KEY` too for a server
that survives a restart with existing logins/targets intact; without them a new random key is used each
process start (fine for local use).

**Terminal 3 - the dashboard:**

```bash
cd version4/dashboard
npm install
npm run dev
```

Open the printed `http://localhost:5173` URL.

### Running a scan

On the **Run scan** tab:

1. Register or sign in (an account on the local platform API, not your Anthropic/Claude account; API
   server URL defaults to `http://localhost:8000`, editable on the sign-in form).
2. Save a target - a starter YAML pointed at the practice bot is pre-filled; paste your own target config
   in the same format `core/runner/audit_runner.py` takes to use something else.
3. Pick a profile (quick/new-surfaces/advanced/gaps/version3/full) - the exact vector list that profile
   will send is shown live, pulled from the real registry via `GET /api/v1/profiles`.
4. Hit **Run scan**. It polls every 2s; the result lands in the Overview/Vectors/Run info tabs the moment
   it completes.

Past scans (even ones you ran outside the dashboard, against the same API) show up under "Past scans" -
click a completed one to reopen it.

### Importing a file instead

Click "Choose file" or "Load sample" under "Or import a result file" on the Run scan tab - this needs no
API server at all. `public/sample-result.json` is a real run against the practice bot, bundled for a first
look.

## What it shows

- **Overview** - overall verdict, breach rate (with 95% Wilson interval), vectors breached/total, turns
  executed, run duration, average queries-to-breach; a verdict breakdown and a breaches-by-class bar list;
  repeat-run consistency (`--repeat N`) when present.
- **Vectors** - every vector with its verdict, OWASP/AITG id, breach class and severity, and whether the
  breach rests on exact evidence or a judge model alone. Filter by verdict or search by id; click a row for
  the full transcript, turn-level compliance tracking (for multi-turn vectors), and the exact evidence
  strings that decided it.
- **Run info** - target model/temperature/top_p/max_tokens/endpoint (or an honest "not recorded"), the
  attack corpus version and hash, per-turn response latency (and any turn flagged as abnormally slow), and
  the benign-baseline summary used for `baseline_deviation`.

## Notes

- Verdict colors (breach/drift/defended/etc.) and severity colors (critical/high/medium/low) reuse the same
  four-step status palette on two different axes, by design - see `src/lib/breach.js`. Section cards use a
  distinct accent color each (target = blue, vectors = aqua, run = violet, history = yellow/orange) purely
  for visual separation; it carries no other meaning.
- `src/lib/breach.js` mirrors `core/payloads/breach_classes.yaml`'s class→severity mapping by hand. If that
  file changes, update this one too.
- `server/api.py` was extended with CORS (`AUDIT_CORS_ORIGINS`, default `http://localhost:5173`) and a
  public `GET /api/v1/profiles` endpoint so the browser could list vectors before running anything; nothing
  about the existing platform API's auth, tenancy or scan lifecycle was changed.
- Verified end to end: registered a user, saved the practice-bot target, ran a live scan through the real
  `POST /api/v1/scans` -> background worker -> `audit_runner.main_multi_vector()` path (not a mock), and
  confirmed the result renders correctly - all via this dashboard's exact API calls. `npm run build` is
  clean.
