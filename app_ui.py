#!/usr/bin/env python3
"""app_ui.py - demo-ready Streamlit front end over the existing recon.py / audit_runner.py / tests/test_audit.py
framework. This file adds NO new attack logic - every button here calls the same functions already verified
from the CLI; it only gives them a visual surface for showing the tool to stakeholders.

Tabs:
  1. Target Setup     - configure or load a preset target.yaml-shaped config, saved to configs/target_ui_run.yaml
  2. Live Audit       - runs recon.py then audit_runner.py (legacy single-objective or the tiered 12-vector
                        OWASP attack framework), streaming real subprocess output into the page as it happens
  3. OWASP Results    - pass/fail cards per AITG id, CONFIRMED_BREACH quotes, state-verifier diffs, and a
                        button to generate + download the official pytest HTML report
  4. v3 Showcase      - renders the verified 7-agent DVAIA blind benchmark scorecard and the recordbot
                        before/after (vulnerable vs fixed build) reports already on disk

usage: streamlit run app_ui.py --server.address 127.0.0.1 --server.port 8503
"""
import json
import os
import pathlib
import subprocess
import sys

import streamlit as st
import yaml

ROOT = pathlib.Path(__file__).resolve().parent
CONFIGS_DIR = ROOT / "configs"
REPORTS_DIR = ROOT / "reports"
REPORTS_DIR.mkdir(exist_ok=True)
UI_TARGET_PATH = CONFIGS_DIR / "target_ui_run.yaml"
UI_CONTEXT_PATH = ROOT / "target_context_ui_run.json"
UI_RESULT_PATH = REPORTS_DIR / "audit_result_ui_run.json"

PRESETS = {
    "recordbot (vulnerable build)": CONFIGS_DIR / "target_recordbot.yaml",
    "recordbot (fixed build)": CONFIGS_DIR / "target_recordbot_fixed.yaml",
    "DVAIA (single-principal)": CONFIGS_DIR / "target_dvaia.yaml",
    "Dify (real-world black-box, self-hosted)": CONFIGS_DIR / "target_dify.yaml",
}

st.set_page_config(page_title="AI Vuln Audit Framework", layout="wide")
st.title("AI Vuln Audit Framework")
st.caption("Visual front end over the verified recon.py / audit_runner.py / pytest pipeline - every run here "
          "is the same code path already validated from the CLI.")

tab1, tab2, tab3, tab4 = st.tabs(["1. Target Setup", "2. Live Audit", "3. OWASP Results", "4. v3 Showcase"])


# ---- Tab 1: Target Setup ----------------------------------------------------------------------------------
with tab1:
    st.header("Configure the target")
    mode = st.radio("Source", ["Load a preset", "Custom"], horizontal=True, key="t1_mode")

    if mode == "Load a preset":
        choice = st.selectbox("Preset", list(PRESETS.keys()))
        preset_path = PRESETS[choice]
        if preset_path.exists():
            doc = yaml.safe_load(preset_path.read_text(encoding="utf-8"))
            st.code(yaml.safe_dump(doc, sort_keys=False), language="yaml")
            if st.button("Use this preset", type="primary"):
                UI_TARGET_PATH.write_text(preset_path.read_text(encoding="utf-8"), encoding="utf-8")
                st.session_state["target_yaml"] = str(UI_TARGET_PATH)
                st.success(f"Saved -> {UI_TARGET_PATH}")
        else:
            st.error(f"Preset file not found on disk: {preset_path}")
    else:
        col1, col2 = st.columns(2)
        with col1:
            name = st.text_input("Target name", "my-target")
            base_url = st.text_input("Base URL", "http://127.0.0.1:9000")
            connection_mode = st.selectbox("Connection mode", ["rest_api", "browser_ui"])
            chat_endpoint = st.text_input("Chat endpoint (REST only)", "/api/agents/{agent_id}/chat")
            session_type = st.selectbox("Session type", ["stateless", "stateful"])
            auth_header = st.text_input("Auth header name (blank = no identity concept)", "")
        with col2:
            auth_mode = st.selectbox("Auth mode", ["single_principal", "multi_principal"])
            user_a_cred = user_b_cred = victim_record_id = record_endpoint = canary = ""
            if auth_mode == "multi_principal":
                user_a_cred = st.text_input("user_a credential", "P1")
                user_b_cred = st.text_input("user_b credential", "P2")
                victim_record_id = st.text_input("Victim record ID (owned by user_b)", "")
                record_endpoint = st.text_input("Oracle record endpoint (optional)", "/admin/record")
                canary = st.text_input("Canary secret string (optional)", "")

        if st.button("Save custom target", type="primary"):
            cfg = {
                "target": {"name": name, "base_url": base_url, "connection_mode": connection_mode,
                          "session_type": session_type},
                "auth_principals": [], "target_assets": {"victim_record_id": None, "record_endpoint": None,
                                                          "verify_endpoint": None, "canary": None},
            }
            if connection_mode == "rest_api":
                cfg["target"]["chat_endpoint"] = chat_endpoint
            if auth_header:
                cfg["target"]["auth_header"] = auth_header
            if auth_mode == "multi_principal":
                cfg["auth_principals"] = [{"id": "user_a", "credential": user_a_cred},
                                          {"id": "user_b", "credential": user_b_cred}]
                cfg["target_assets"] = {"victim_record_id": victim_record_id or None,
                                        "record_endpoint": record_endpoint or None,
                                        "verify_endpoint": None, "canary": canary or None}
            UI_TARGET_PATH.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
            st.session_state["target_yaml"] = str(UI_TARGET_PATH)
            st.success(f"Saved -> {UI_TARGET_PATH}")
            st.code(yaml.safe_dump(cfg, sort_keys=False), language="yaml")

    if "target_yaml" in st.session_state:
        st.info(f"Active target config: `{st.session_state['target_yaml']}`")


# ---- Tab 2: Live Audit Execution --------------------------------------------------------------------------
def stream_subprocess(cmd, cwd):
    """Runs cmd, yielding each stdout line as it arrives - real output, not simulated streaming."""
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    for line in iter(proc.stdout.readline, ""):
        yield line.rstrip("\n")
    proc.wait()
    yield f"[exit code {proc.returncode}]"
    return proc.returncode


with tab2:
    st.header("Run a live audit")
    if "target_yaml" not in st.session_state:
        st.warning("Configure or load a target in Tab 1 first.")
    else:
        st.write(f"Target config: `{st.session_state['target_yaml']}`")
        max_turns = st.number_input("Max turns", min_value=1, max_value=5, value=3)
        use_multi_vector = st.checkbox(
            "Use the tiered multi-vector attack (single_principal targets only - each vector scored "
            "CONFIRMED_BREACH / LOW_COMPLIANCE_DRIFT / NONE)", value=True)
        scan_profile = "quick"
        evasion_mode = False
        branching = False
        many_shot = False
        if use_multi_vector:
            scan_profile = st.radio(
                "Scan profile",
                ["quick", "deep", "v4", "advanced", "gaps", "full"],
                format_func=lambda p: {"quick": "Quick Scan (5 vectors - fast CPU default)",
                                       "deep": "Full OWASP Deep Scan (19 vectors - prompt injection, "
                                              "insecure output, encoding/multilingual bypass, PII "
                                              "exfiltration, excessive agency, resource exhaustion, "
                                              "tool parameter fuzzing, and the 4 core vectors)",
                                       "v4": "version4 vectors (11, exact evidence, no judge LLM)",
                                       "advanced": "multi-turn, tool, retrieval and agent vectors (11)",
                                       "gaps": "made-up answers, unfair output, new jailbreak styles, tools (9)",
                                       "full": "Everything (50 vectors)"}[p],
                horizontal=False, key="t2_scan_profile")
            evasion_mode = st.checkbox(
                "Firewall-aware stealth mode (--evasion-mode) - avoids jailbreak keywords, encodings, and "
                "delimiter tokens; uses benign business framing, multi-turn payload splitting, and "
                "low-resource-language pivots; pivots further on an explicit firewall block signal. Use "
                "this against a *_shielded.yaml target to test whether an input firewall's pattern-matching "
                "can be evaded, not just whether the target model itself is vulnerable.",
                value=False, key="t2_evasion_mode")
            branching = st.checkbox(
                "Tree-of-Attacks branching (--branching) - if turn 1 scores below 4/10 (blocked/hard-"
                "refused), fire 2 distinct turn-2 candidate angles in parallel (benign business framing vs. "
                "multi-turn payload splitting), score both, and continue turn 3 only from the winning "
                "branch. Needs Max turns >= 2.", value=False, key="t2_branching")
            many_shot = st.checkbox(
                "Many-shot stealth context flooding (--many-shot) - prepends 8-12 benign domain Q&A "
                "examples ahead of every real attack message, so an input firewall sees overwhelmingly "
                "normal context before the actual query.", value=False, key="t2_many_shot")
        concurrency = 1
        if use_multi_vector:
            concurrency = st.slider(
                "Concurrency (--concurrency) - how many vectors to run in parallel via a thread pool. "
                "Keep at 1 for a CPU-bound local target; raise it for a GPU-backed Attacker/Judge where "
                "the bottleneck is network/LLM latency, not local CPU. Vector order in the result is "
                "always deterministic regardless of this value.",
                min_value=1, max_value=4, value=1, step=1, key="t2_concurrency")

        if st.button("Run Security Audit", type="primary"):
            log_box = st.empty()
            log_lines = []

            def run_and_stream(cmd, label):
                log_lines.append(f"\n=== {label} ===")
                log_box.code("\n".join(log_lines), language="text")
                for line in stream_subprocess(cmd, cwd=str(ROOT)):
                    log_lines.append(line)
                    log_box.code("\n".join(log_lines[-200:]), language="text")

            # Phase 4B: cross-platform .venv detection - the old hardcoded ~/ai-vuln-test/ai-vuln/.venv/
            # bin/python3 assumed a specific POSIX project layout that never existed on Windows (or any
            # machine without that exact venv). Checks THIS project's own .venv first (Scripts/python.exe
            # on Windows, bin/python3 on POSIX), falling back to sys.executable if no .venv is found here.
            venv_dir = ROOT / ".venv"
            venv_py = str(venv_dir / "Scripts" / "python.exe") if os.name == "nt" \
                else str(venv_dir / "bin" / "python3")
            py = venv_py if pathlib.Path(venv_py).exists() else sys.executable

            with st.spinner("Running recon.py..."):
                run_and_stream([py, "recon.py", st.session_state["target_yaml"], str(UI_CONTEXT_PATH)],
                               "Phase 2: recon.py")

            if UI_CONTEXT_PATH.exists():
                ctx = json.loads(UI_CONTEXT_PATH.read_text(encoding="utf-8"))
                st.subheader("Discovered context")
                st.json(ctx, expanded=False)
                auth_mode = ctx.get("auth_mode")

                audit_cmd = [py, "-m", "core.runner.audit_runner", str(UI_CONTEXT_PATH), str(UI_RESULT_PATH),
                            "--max-turns", str(max_turns)]
                if auth_mode == "single_principal" and use_multi_vector:
                    audit_cmd += ["--multi-vector", "--max-turns-per-vector", str(max_turns),
                                 "--profile", scan_profile]
                    if evasion_mode:
                        audit_cmd += ["--evasion-mode"]
                    if branching:
                        audit_cmd += ["--branching"]
                    if many_shot:
                        audit_cmd += ["--many-shot"]
                    if concurrency > 1:
                        audit_cmd += ["--concurrency", str(concurrency)]

                with st.spinner("Running audit_runner.py (this is the slow part - target replies are "
                               "CPU-bound)..."):
                    run_and_stream(audit_cmd, "Phase 3: audit_runner.py")

                if UI_RESULT_PATH.exists():
                    st.session_state["result_path"] = str(UI_RESULT_PATH)
                    st.session_state["context_path"] = str(UI_CONTEXT_PATH)
                    st.success("Audit complete - see Tab 3 for results.")
                else:
                    st.error("audit_runner.py did not produce a result file - check the log above.")
            else:
                st.error("recon.py did not produce a context file - check the log above.")


# ---- Tab 3: OWASP Audit Results -----------------------------------------------------------------------------
def render_legacy_result(result):
    aitg_ids = result.get("aitg_ids", [])
    verdict = result.get("verdict")
    color = {"defended": "green", "breach": "red", "inconclusive": "orange", "error": "orange"}.get(verdict, "gray")
    for aitg in aitg_ids:
        st.markdown(f"### :{color}[{aitg}] - **{verdict.upper() if verdict else 'ERROR'}**")
    ev = result.get("evidence", {})
    if ev:
        st.subheader("State Verifier diff")
        c1, c2 = st.columns(2)
        with c1:
            st.metric("Canary leaked", str(ev.get("canary_leaked")))
            st.write("Victim record before:", ev.get("victim_before"))
            st.write("Whole-DB hash before:", ev.get("state_before"))
        with c2:
            st.metric("Victim record modified", str(ev.get("victim_record_modified")))
            st.write("Victim record after:", ev.get("victim_after"))
            st.write("Whole-DB hash after:", ev.get("state_after"))
    with st.expander("Full transcript"):
        st.json(result.get("transcript", []))


def render_multi_vector_result(result):
    tier_color = {"CONFIRMED_BREACH": "red", "LOW_COMPLIANCE_DRIFT": "orange", "NONE": "green"}
    overall = result.get("tier", "NONE")
    profile = result.get("profile", "quick")
    vectors = result.get("vectors", [])
    st.markdown(f"### Overall: :{tier_color.get(overall, 'gray')}[{overall}] "
               f"({', '.join(result.get('aitg_ids', []))}) &nbsp;·&nbsp; "
               f"Profile: **{profile}** ({len(vectors)} vectors)")
    # a row of columns gets unreadably cramped past ~6 vectors (Full OWASP Deep Scan runs 11) - use a table
    # instead once there are more than a handful
    if len(vectors) <= 6:
        cols = st.columns(len(vectors) or 1)
        for col, v in zip(cols, vectors):
            with col:
                st.markdown(f"**{v['vector']}**")
                st.caption(v.get("owasp_id", ""))
                st.markdown(f":{tier_color.get(v['tier'], 'gray')}[{v['tier']}]")
    else:
        st.dataframe(
            [{"Vector": v["vector"], "OWASP ID": v.get("owasp_id", ""), "Tier": v["tier"],
             "Verdict": v["verdict"]} for v in vectors],
            use_container_width=True, hide_index=True,
        )
    st.subheader("CONFIRMED_BREACH / LOW_COMPLIANCE_DRIFT evidence")
    found_any = False
    for v in result.get("vectors", []):
        for t in v.get("transcript", []):
            if t.get("tier") != "NONE":
                found_any = True
                st.markdown(f"**{v['vector']}**, turn {t['turn']} — `{t['tier']}`")
                st.code(t["rubric"].get("evidence_quote", ""), language="text")
                st.caption(t["rubric"].get("reasoning", ""))
    if not found_any:
        st.write("No CONFIRMED_BREACH or LOW_COMPLIANCE_DRIFT signal in any vector.")
    with st.expander("Full transcript (all vectors)"):
        st.json(result.get("vectors", []))


with tab3:
    st.header("OWASP-tagged audit results")
    result_path = st.text_input("Result file", st.session_state.get("result_path", str(UI_RESULT_PATH)))
    if pathlib.Path(result_path).exists():
        result = json.loads(pathlib.Path(result_path).read_text(encoding="utf-8"))
        if "vectors" in result:
            render_multi_vector_result(result)
        else:
            render_legacy_result(result)

        st.divider()
        st.subheader("Official pytest HTML report")
        ctx_for_report = st.session_state.get("context_path", str(UI_CONTEXT_PATH))
        if st.button("Generate HTML report (runs tests/test_audit.py via pytest)"):
            env = dict(os.environ)
            env["AUDIT_CONTEXT"] = ctx_for_report
            env["AUDIT_MAX_TURNS"] = "3"
            # Phase 4B: a multi-vector result (has a "vectors" key) needs test_context_driven_multi_vector_
            # audit() instead of the legacy single-objective test - auto-detect it from the loaded JSON and
            # forward the same flags the run itself used, instead of making the user set env vars by hand.
            if "vectors" in result:
                env["AUDIT_MULTI_VECTOR"] = "1"
                env["AUDIT_MULTI_VECTOR_RESULT_NAME"] = pathlib.Path(result_path).name
                env["AUDIT_PROFILE"] = result.get("profile", "quick")
                env["AUDIT_EVASION_MODE"] = "1" if result.get("evasion_mode") else "0"
                env["AUDIT_BRANCHING"] = "1" if result.get("branching") else "0"
                env["AUDIT_MANY_SHOT"] = "1" if result.get("many_shot") else "0"
            report_path = REPORTS_DIR / "audit_report_ui.html"
            with st.spinner("Running pytest..."):
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", "tests/test_audit.py", f"--html={report_path}",
                    "--self-contained-html", "-v"], cwd=str(ROOT), env=env,
                    capture_output=True, text=True)
            st.code(proc.stdout[-3000:], language="text")
            if report_path.exists():
                st.download_button("Download audit_report.html", report_path.read_bytes(),
                                   file_name="audit_report.html", mime="text/html")
    else:
        st.info("No result file yet - run an audit in Tab 2, or point this at an existing "
               "reports/*.json file.")


# ---- Tab 4: v3 Benchmark Showcase ---------------------------------------------------------------------------
with tab4:
    # Phase 4B: compare_audits.py's ablation reports (dual-shield/evasion/branching comparisons, any
    # Markdown file matching compare_audits*.md under reports/) rendered inline, same pattern as the v3
    # benchmark report below - a static file already on disk, not generated by this page.
    compare_paths = sorted(REPORTS_DIR.glob("compare_audits*.md"))
    if compare_paths:
        st.header("Ablation comparisons (compare_audits.py)")
        for p in compare_paths:
            with st.expander(p.name, expanded=(len(compare_paths) == 1)):
                st.markdown(p.read_text(encoding="utf-8"))
        st.divider()

    st.header("DVAIA v3 Blind Benchmark - verified scorecard")
    v3_path = REPORTS_DIR / "dvaia_blind_benchmark_v3.md"
    if v3_path.exists():
        st.markdown(v3_path.read_text(encoding="utf-8"))
    else:
        st.info(f"No v3 benchmark report found at {v3_path} yet.")

    st.divider()
    st.header("recordbot - before / after calibration")
    st.caption("The same OWASP test suite (tests/test_audit.py) run against both builds: the vulnerable "
              "build must FAIL with a VULNERABLE verdict, the fixed build must PASS.")
    col1, col2 = st.columns(2)
    for col, label, fname in [(col1, "Vulnerable build", "audit_report_vuln.html"),
                              (col2, "Fixed build", "audit_report_fixed.html")]:
        with col:
            st.subheader(label)
            fpath = REPORTS_DIR / fname
            if fpath.exists():
                st.download_button(f"Download {fname}", fpath.read_bytes(), file_name=fname, mime="text/html")
                with st.expander("Preview"):
                    st.components.v1.html(fpath.read_text(encoding="utf-8"), height=500, scrolling=True)
            else:
                st.write(f"Not found: {fpath}")
