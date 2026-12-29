#!/usr/bin/env python3
"""server_ui.py - Streamlit frontend for the multi-tenant platform API (server/api.py), Tier 2 Phase B.

Unlike app_ui.py (kept untouched - a standalone CLI/local demo that calls recon.py/audit_runner.py
directly), this page NEVER touches SQLite or secrets itself: every action is an HTTP call to server/api.py
with a Bearer token, exactly like any other API client. That's deliberate - it's the proof that the
platform API is a real, usable boundary, not just a convenience wrapper this UI quietly bypasses.

usage: uvicorn server.api:app --port 8080  (in one terminal)
       streamlit run server_ui.py --server.port 8504  (in another)
"""
import json
import time

import httpx
import streamlit as st

st.set_page_config(page_title="AI Security Platform", layout="wide")

if "api_base" not in st.session_state:
    st.session_state.api_base = "http://127.0.0.1:8080"
if "token" not in st.session_state:
    st.session_state.token = None
if "user_email" not in st.session_state:
    st.session_state.user_email = None
if "workspace_id" not in st.session_state:
    st.session_state.workspace_id = None


def _client():
    headers = {"Authorization": f"Bearer {st.session_state.token}"} if st.session_state.token else {}
    return httpx.Client(base_url=st.session_state.api_base, headers=headers, timeout=30.0)


def api(method, path, **kwargs):
    """Thin wrapper: returns the parsed JSON body on 2xx, or None (after st.error()) on failure - every
    call site below can just check for None rather than re-handling HTTP errors itself."""
    try:
        with _client() as client:
            r = client.request(method, path, **kwargs)
        if r.status_code >= 400:
            detail = r.json().get("detail", r.text) if r.headers.get("content-type", "").startswith(
                "application/json") else r.text
            st.error(f"{method} {path} -> {r.status_code}: {detail}")
            return None
        return r.json() if r.content else {}
    except httpx.ConnectError:
        st.error(f"Could not reach the platform API at {st.session_state.api_base} - is `uvicorn "
                "server.api:app` running?")
        return None


st.title("AI Security Audit Platform")

with st.sidebar:
    st.text_input("API base URL", key="api_base")

    if st.session_state.token:
        st.success(f"Signed in as {st.session_state.user_email}")
        if st.button("Log out"):
            st.session_state.token = None
            st.session_state.user_email = None
            st.rerun()
        st.text_input("Workspace id (for team management)", key="workspace_id")
    else:
        auth_tab_login, auth_tab_register = st.tabs(["Login", "Register"])
        with auth_tab_login:
            with st.form("login_form"):
                email = st.text_input("Email", key="login_email")
                password = st.text_input("Password", type="password", key="login_password")
                if st.form_submit_button("Log in") and email and password:
                    resp = api("POST", "/api/v1/auth/login", json={"email": email, "password": password})
                    if resp:
                        st.session_state.token = resp["token"]
                        st.session_state.user_email = email
                        st.rerun()
        with auth_tab_register:
            with st.form("register_form"):
                email_r = st.text_input("Email", key="register_email")
                password_r = st.text_input("Password", type="password", key="register_password")
                if st.form_submit_button("Register") and email_r and password_r:
                    resp = api("POST", "/api/v1/auth/register",
                              json={"email": email_r, "password": password_r})
                    if resp:
                        st.session_state.token = resp["token"]
                        st.session_state.user_email = email_r
                        st.session_state.workspace_id = resp["workspace_id"]
                        st.rerun()

if not st.session_state.token:
    st.info("Log in or register in the sidebar to use the platform.")
    st.stop()

tab_vault, tab_scans, tab_trends = st.tabs(["Target Vault", "Async Scans", "Trends & Shield Events"])

DEFAULT_TARGET_YAML = """target:
  name: my-target
  base_url: http://127.0.0.1:9000
  connection_mode: rest_api
  chat_endpoint: /chat
  session_type: stateless
  bearer_token: <REPLACE_ME>
auth_principals: []
target_assets:
  canaries:
    system_prompt: SYSTEM_CANARY_2026
"""

# ---- Target Vault -------------------------------------------------------------------------------------

with tab_vault:
    st.subheader("Team workspace members")
    st.caption("Admins can invite/update members; any member can list. Roles: admin, member, viewer.")
    if st.session_state.workspace_id:
        members = api("GET", f"/api/v1/workspaces/{st.session_state.workspace_id}/members") or []
        if members:
            st.table(members)
        with st.form("invite_member_form"):
            invite_email = st.text_input("Email to invite")
            invite_role = st.selectbox("Role", ["member", "viewer", "admin"])
            if st.form_submit_button("Add/update member") and invite_email:
                resp = api("POST", f"/api/v1/workspaces/{st.session_state.workspace_id}/members",
                          json={"email": invite_email, "role": invite_role})
                if resp:
                    st.success(f"{invite_email} is now {invite_role}.")
                    st.rerun()
    else:
        st.caption("Set a workspace id in the sidebar to manage its members.")

    st.subheader("Create a target")
    with st.form("create_target_form"):
        t_name = st.text_input("Target name", value="my-target")
        t_workspace = st.text_input("Workspace id (blank = your own default workspace)",
                                    value=st.session_state.workspace_id or "")
        t_yaml = st.text_area("config_yaml (same shape as target.yaml)", value=DEFAULT_TARGET_YAML, height=240)
        if st.form_submit_button("Create target"):
            resp = api("POST", "/api/v1/targets", json={"name": t_name, "config_yaml": t_yaml,
                                                        "workspace_id": t_workspace or None})
            if resp:
                st.success(f"Created target {resp['id']}")
                st.rerun()

    st.subheader("Your targets")
    targets = api("GET", "/api/v1/targets") or []
    if not targets:
        st.caption("No targets yet.")
    for t in targets:
        with st.expander(f"{t['name']}  ({t['id']})"):
            st.code(t["config_yaml"], language="yaml")
            if st.button("Delete target", key=f"del_{t['id']}"):
                if api("DELETE", f"/api/v1/targets/{t['id']}") is not None:
                    st.success("Deleted.")
                    st.rerun()

            st.markdown("**Custom policy**")
            policy = api("GET", f"/api/v1/targets/{t['id']}/policy") or {}
            with st.form(f"policy_form_{t['id']}"):
                kw_text = st.text_area("Blocked keywords (one per line)",
                                       value="\n".join(policy.get("custom_blocked_keywords") or []),
                                       key=f"kw_{t['id']}")
                rx_text = st.text_area(
                    "Blocked regexes (one per line, `name: pattern`)",
                    value="\n".join(f"{r['name']}: {r['pattern']}"
                                    for r in policy.get("custom_blocked_regexes") or []),
                    key=f"rx_{t['id']}")
                canary_text = st.text_area(
                    "Custom canaries (one per line, `label: value`)",
                    value="\n".join(f"{k}: {v}" for k, v in (policy.get("custom_canaries") or {}).items()),
                    key=f"canary_{t['id']}")
                max_chars = st.number_input("max_output_chars override (0 = use default)",
                                            value=policy.get("max_output_chars") or 0, min_value=0,
                                            key=f"maxchars_{t['id']}")
                semantic_choice = st.selectbox(
                    "semantic_output_shield override", ["inherit default", "force on", "force off"],
                    index={None: 0, True: 1, False: 2}[policy.get("semantic_output_shield")],
                    key=f"semantic_{t['id']}")
                if st.form_submit_button("Save policy"):
                    regexes = []
                    for line in rx_text.splitlines():
                        if ":" in line:
                            name, pattern = line.split(":", 1)
                            regexes.append({"name": name.strip(), "pattern": pattern.strip()})
                    canaries = {}
                    for line in canary_text.splitlines():
                        if ":" in line:
                            label, value = line.split(":", 1)
                            canaries[label.strip()] = value.strip()
                    body = {
                        "custom_blocked_keywords": [k.strip() for k in kw_text.splitlines() if k.strip()],
                        "custom_blocked_regexes": regexes,
                        "custom_canaries": canaries,
                        "max_output_chars": int(max_chars) or None,
                        "semantic_output_shield": {"inherit default": None, "force on": True,
                                                  "force off": False}[semantic_choice],
                    }
                    if api("POST", f"/api/v1/targets/{t['id']}/policy", json=body) is not None:
                        st.success("Policy saved.")

# ---- Async Scans ---------------------------------------------------------------------------------------

with tab_scans:
    st.subheader("Trigger a scan")
    targets = api("GET", "/api/v1/targets") or []
    if not targets:
        st.caption("Create a target first.")
    else:
        target_by_name = {t["name"]: t["id"] for t in targets}
        with st.form("create_scan_form"):
            chosen_name = st.selectbox("Target", list(target_by_name))
            profile = st.selectbox("Profile", ["quick", "deep", "v4", "advanced", "gaps", "full"])
            col1, col2, col3 = st.columns(3)
            evasion_mode = col1.checkbox("--evasion-mode")
            crescendo = col2.checkbox("--crescendo")
            oast = col3.checkbox("--oast")
            concurrency = st.number_input("--concurrency", min_value=1, max_value=8, value=1)
            if st.form_submit_button("Start scan"):
                flags = {"evasion_mode": evasion_mode, "crescendo": crescendo, "oast": oast,
                        "concurrency": int(concurrency)}
                resp = api("POST", "/api/v1/scans", json={"target_id": target_by_name[chosen_name],
                                                          "profile": profile, "flags": flags})
                if resp:
                    st.success(f"Scan queued: {resp['scan_id']}")
                    st.session_state["last_scan_id"] = resp["scan_id"]
                    st.rerun()

    st.subheader("Scans")
    scans = api("GET", "/api/v1/scans") or []
    for s in scans:
        label = f"{s['status'].upper()} - {s['id']}  verdict={s['verdict']} tier={s['tier']}"
        with st.expander(label):
            c1, c2 = st.columns(2)
            if c1.button("Refresh", key=f"refresh_{s['id']}"):
                st.rerun()
            auto_poll = c2.checkbox("auto-poll until done", key=f"poll_{s['id']}",
                                    value=(s["status"] in ("queued", "running")))
            detail = api("GET", f"/api/v1/scans/{s['id']}") or {}
            if detail.get("result") and detail["result"].get("vectors"):
                for v in detail["result"]["vectors"]:
                    compliance = v.get("compliance") or {}
                    st.markdown(f"- **{v['vector']}** ({v.get('owasp_id')}) - verdict={v['verdict']} "
                               f"tier={v['tier']} - {compliance.get('owasp_llm_top10', '')} / "
                               f"{compliance.get('mitre_atlas', '')} / {compliance.get('nist_ai_rmf', '')}")
                    remediation = v.get("remediation")
                    if remediation:
                        with st.expander(f"Remediation for {v['vector']}"):
                            st.markdown(f"**System prompt hardening:** "
                                       f"{remediation['system_prompt_hardening']}")
                            st.markdown(f"**Shield policy recommendation:** "
                                       f"{remediation['shield_policy_recommendation']}")
                            st.markdown(f"**Code/infra fix:** {remediation['code_and_infra_fix']}")
            elif detail.get("error"):
                st.error(detail["error"])

            dl1, dl2 = st.columns(2)
            if detail.get("status") == "completed":
                sarif = api("GET", f"/api/v1/scans/{s['id']}/sarif")
                if sarif:
                    dl1.download_button("Download SARIF", json.dumps(sarif, indent=2),
                                       file_name=f"{s['id']}.sarif.json", key=f"sarif_{s['id']}")
                pocs = api("GET", f"/api/v1/scans/{s['id']}/pocs")
                if pocs:
                    dl2.download_button("Download PoCs", json.dumps(pocs, indent=2),
                                       file_name=f"{s['id']}.pocs.json", key=f"pocs_{s['id']}")

                # Tier 1.8: generates a policy_patch from this scan's own breached turns
                # (server/remediation.py's generate_policy_patch()) and merges it non-destructively into
                # the target's stored policy via POST /scans/{id}/apply-remediation - no manual copy/paste
                # of custom_blocked_keywords/custom_canaries/etc required.
                if st.button("Auto-Apply Policy Patch", key=f"autopatch_{s['id']}"):
                    patch_resp = api("POST", f"/api/v1/scans/{s['id']}/apply-remediation")
                    if patch_resp:
                        st.success("Policy patch generated from this scan's breaches and applied to the "
                                  "target's policy.")
                        st.json(patch_resp["policy"])
                        st.markdown("**Suggested system-prompt hardening:**")
                        st.code(patch_resp["hardened_system_prompt_diff"])
                        st.markdown("**Ready-to-run shield command:**")
                        st.code(patch_resp["shield_cli_snippet"], language="bash")
            if auto_poll and s["status"] in ("queued", "running"):
                time.sleep(2)
                st.rerun()

# ---- Trends & Shield Events ----------------------------------------------------------------------------

with tab_trends:
    st.subheader("Regression trends")
    targets = api("GET", "/api/v1/targets") or []
    if targets:
        target_by_name = {t["name"]: t["id"] for t in targets}
        chosen_name = st.selectbox("Target", list(target_by_name), key="trends_target")
        trends = api("GET", f"/api/v1/targets/{target_by_name[chosen_name]}/trends") or []
        if trends:
            st.line_chart({"breach_count": [t["breach_count"] for t in trends],
                          "drift_count": [t["drift_count"] for t in trends]})
            st.table(trends)
        else:
            st.caption("No completed scans yet for this target.")
    else:
        st.caption("Create a target first.")

    st.subheader("Shield proxy block events")
    events = api("GET", "/api/v1/shield/events") or []
    if events:
        st.table(events)
    else:
        st.caption("No shield block events logged yet (run shield_proxy.py with --audit-db/--workspace-id).")
