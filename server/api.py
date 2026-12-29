"""Tier 2 Phase A: multi-tenant FastAPI platform API wrapping the existing CLI scripts (recon.py,
core/runner/audit_runner.py) - the CLI itself is untouched, this is a separate, additive layer.

Run directly: `uvicorn server.api:app --reload` (from version4/). AUDIT_DB_PATH/AUDIT_AUTH_SECRET/
AUDIT_VAULT_KEY configure storage/signing/encryption - see server/db.py, server/auth.py, server/crypto.py.
AUDIT_CORS_ORIGINS (comma-separated, default http://localhost:5173) lets the browser dashboard in
dashboard/ call this API cross-origin; AUDIT_ALLOW_PRIVATE_TARGETS=1 is needed to scan a target on
localhost/a private network (the practice bot included) - see target_guard.py.
"""
import json
import os

import yaml
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from . import auth, crypto, db, exporters, policies, remediation, target_guard, worker

app = FastAPI(title="AI Security Audit Platform API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in
                  os.environ.get("AUDIT_CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    db.init_db()


class RegisterRequest(BaseModel):
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class TargetCreateRequest(BaseModel):
    name: str
    config_yaml: str
    workspace_id: str | None = None  # defaults to the caller's own (owned) workspace if omitted


class WorkspaceMemberRequest(BaseModel):
    email: str
    role: str = "member"


VALID_WORKSPACE_ROLES = {"admin", "member", "viewer"}


class ScanCreateRequest(BaseModel):
    target_id: str
    profile: str = "quick"
    flags: dict = {}


class PolicyRequest(BaseModel):
    custom_blocked_regexes: list = []
    custom_blocked_keywords: list = []
    max_output_chars: int | None = None
    semantic_output_shield: bool | None = None
    custom_canaries: dict = {}
    allowed_image_hosts: list = []


def _get_active_workspace_id(conn, user_id):
    row = conn.execute("SELECT id FROM workspaces WHERE owner_id = ? ORDER BY created_at ASC LIMIT 1",
                      (user_id,)).fetchone()
    if row:
        return row[0]
    ids = sorted(auth.user_workspace_ids(conn, user_id))
    if not ids:
        raise HTTPException(status_code=404, detail="user has no workspace")
    return ids[0]


def _load_target_scoped(conn, target_id, user, allowed_roles=None):
    target = conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
    if not target:
        raise HTTPException(status_code=404, detail="not found")
    auth.require_workspace_access(conn, target["workspace_id"], user, allowed_roles=allowed_roles)
    return target


def _load_scan_scoped(conn, scan_id, user, allowed_roles=None):
    scan = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        raise HTTPException(status_code=404, detail="not found")
    auth.require_workspace_access(conn, scan["workspace_id"], user, allowed_roles=allowed_roles)
    return scan


# Tier 2.5 RBAC: viewer = read-only GETs (allowed_roles=None below - membership alone is enough); member =
# create targets, run scans, edit policies; admin = delete targets and manage workspace membership.
WRITE_ROLES = {"admin", "member"}
ADMIN_ONLY = {"admin"}


@app.get("/api/v1/healthz")
def healthz():
    return {"ok": True}


_AUDIT_RUNNER = None


def _audit_runner():
    """Lazy import, same sys.path trick as worker.default_scan_executor() - this module is only needed to
    list the (public, non-tenant) attack vector registry, not to run anything."""
    global _AUDIT_RUNNER
    if _AUDIT_RUNNER is None:
        import sys
        this_dir = os.path.dirname(os.path.abspath(__file__))
        repo_root = os.path.dirname(this_dir)
        core_runner_dir = os.path.join(repo_root, "core", "runner")
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        if core_runner_dir not in sys.path:
            sys.path.insert(0, core_runner_dir)
        import audit_runner
        _AUDIT_RUNNER = audit_runner
    return _AUDIT_RUNNER


@app.get("/api/v1/profiles")
def list_profiles():
    """Public - the attack vector registry is not tenant data. Lets a UI show which vectors a profile will
    run before a scan is created."""
    runner = _audit_runner()
    return {
        name: [{"id": v["id"], "owasp_id": v.get("owasp_id"), "goal": v.get("goal") or v.get("objective")}
              for v in runner.vectors_for_profile(name)]
        for name in runner.SCAN_PROFILES
    }


@app.post("/api/v1/auth/register", status_code=201)
def register(body: RegisterRequest):
    conn = db.get_conn()
    try:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (body.email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="email already registered")
        user_id = db.new_id()
        conn.execute("INSERT INTO users (id, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                    (user_id, body.email, auth.hash_password(body.password), "admin", db.now()))
        workspace_id = db.new_id()
        conn.execute("INSERT INTO workspaces (id, name, owner_id, created_at) VALUES (?, ?, ?, ?)",
                    (workspace_id, f"{body.email}'s workspace", user_id, db.now()))
        conn.execute("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (?, ?, 'admin')",
                    (workspace_id, user_id))
        conn.commit()
        token = auth.create_token(user_id)
        return {"token": token, "user_id": user_id, "workspace_id": workspace_id}
    finally:
        conn.close()


@app.post("/api/v1/auth/login")
def login(body: LoginRequest):
    if target_guard.login_locked(body.email):
        raise HTTPException(status_code=429, detail="too many failed logins, try again later")
    conn = db.get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (body.email,)).fetchone()
        if not row or not auth.verify_password(body.password, row["password_hash"]):
            target_guard.record_failed_login(body.email)
            raise HTTPException(status_code=401, detail="invalid email or password")
        return {"token": auth.create_token(row["id"]), "user_id": row["id"]}
    finally:
        conn.close()


@app.post("/api/v1/workspaces/{workspace_id}/members", status_code=201)
def add_workspace_member(workspace_id: str, body: WorkspaceMemberRequest,
                         user: dict = Depends(auth.get_current_user)):
    if body.role not in VALID_WORKSPACE_ROLES:
        raise HTTPException(status_code=400,
                            detail=f"role must be one of {sorted(VALID_WORKSPACE_ROLES)}")
    conn = db.get_conn()
    try:
        auth.require_workspace_access(conn, workspace_id, user, allowed_roles=ADMIN_ONLY)
        target_user = conn.execute("SELECT id FROM users WHERE email = ?", (body.email,)).fetchone()
        if not target_user:
            raise HTTPException(status_code=404, detail="no user with that email")
        conn.execute(
            "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (?, ?, ?) "
            "ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role",
            (workspace_id, target_user["id"], body.role))
        conn.commit()
        return {"workspace_id": workspace_id, "user_id": target_user["id"], "email": body.email,
               "role": body.role}
    finally:
        conn.close()


@app.get("/api/v1/workspaces/{workspace_id}/members")
def list_workspace_members(workspace_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        auth.require_workspace_access(conn, workspace_id, user)  # any member/owner may list
        rows = conn.execute(
            "SELECT wm.user_id, wm.role, u.email FROM workspace_members wm JOIN users u "
            "ON u.id = wm.user_id WHERE wm.workspace_id = ?", (workspace_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/v1/targets", status_code=201)
def create_target(body: TargetCreateRequest, user: dict = Depends(auth.get_current_user)):
    try:
        doc = yaml.safe_load(body.config_yaml) or {}
    except yaml.YAMLError as e:
        raise HTTPException(status_code=400, detail=f"invalid YAML: {e}")
    if not isinstance(doc, dict) or "target" not in doc:
        raise HTTPException(status_code=400, detail="config_yaml must have a top-level 'target' key")
    problem = target_guard.check_target_config(doc)
    if problem:
        raise HTTPException(status_code=400, detail=f"target not allowed: {problem}")

    conn = db.get_conn()
    try:
        if body.workspace_id:
            auth.require_workspace_access(conn, body.workspace_id, user, allowed_roles=WRITE_ROLES)
            workspace_id = body.workspace_id
        else:
            workspace_id = _get_active_workspace_id(conn, user["id"])
        sanitized_yaml, encrypted_secrets = crypto.split_and_encrypt_target(body.config_yaml)
        target_id = db.new_id()
        conn.execute(
            "INSERT INTO targets (id, workspace_id, name, config_yaml, encrypted_secrets, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (target_id, workspace_id, body.name, sanitized_yaml, encrypted_secrets, db.now()))
        conn.commit()
        return {"id": target_id, "name": body.name, "workspace_id": workspace_id,
               "config_yaml": sanitized_yaml}
    finally:
        conn.close()


@app.get("/api/v1/targets")
def list_targets(user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        ws_ids = auth.user_workspace_ids(conn, user["id"])
        if not ws_ids:
            return []
        placeholders = ",".join("?" * len(ws_ids))
        rows = conn.execute(f"SELECT id, workspace_id, name, config_yaml, created_at FROM targets "
                           f"WHERE workspace_id IN ({placeholders}) ORDER BY created_at DESC",
                           tuple(ws_ids)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/v1/targets/{target_id}")
def get_target(target_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        target = _load_target_scoped(conn, target_id, user)
        return {"id": target["id"], "workspace_id": target["workspace_id"], "name": target["name"],
               "config_yaml": target["config_yaml"], "created_at": target["created_at"]}
    finally:
        conn.close()


@app.delete("/api/v1/targets/{target_id}", status_code=204)
def delete_target(target_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        _load_target_scoped(conn, target_id, user, allowed_roles=ADMIN_ONLY)
        conn.execute("DELETE FROM scan_jobs WHERE target_id = ?", (target_id,))
        conn.execute("DELETE FROM policies WHERE target_id = ?", (target_id,))
        conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))
        conn.commit()
        return None
    finally:
        conn.close()


@app.post("/api/v1/scans", status_code=202)
def create_scan(body: ScanCreateRequest, user: dict = Depends(auth.get_current_user)):
    body.flags = target_guard.clamp_flags(body.flags)
    conn = db.get_conn()
    try:
        target = _load_target_scoped(conn, body.target_id, user, allowed_roles=WRITE_ROLES)
    finally:
        conn.close()
    scan_executor = getattr(app.state, "scan_executor", None)
    scan_id = worker.submit_scan(target["workspace_id"], target["id"], body.profile, body.flags, user["id"],
                                 scan_executor=scan_executor)
    return {"scan_id": scan_id, "status": "queued"}


def _scan_summary(row):
    return {"id": row["id"], "target_id": row["target_id"], "workspace_id": row["workspace_id"],
           "status": row["status"], "profile": row["profile"], "verdict": row["verdict"],
           "tier": row["tier"], "breach_count": row["breach_count"], "drift_count": row["drift_count"],
           "error": row["error"], "created_at": row["created_at"], "finished_at": row["finished_at"]}


@app.get("/api/v1/scans")
def list_scans(user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        ws_ids = auth.user_workspace_ids(conn, user["id"])
        if not ws_ids:
            return []
        placeholders = ",".join("?" * len(ws_ids))
        rows = conn.execute(f"SELECT * FROM scan_jobs WHERE workspace_id IN ({placeholders}) "
                           f"ORDER BY created_at DESC", tuple(ws_ids)).fetchall()
        return [_scan_summary(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user)
        out = _scan_summary(scan)
        result = json.loads(scan["result_json"]) if scan["result_json"] else None
        if result and result.get("vectors") is not None:
            for v in result["vectors"]:
                v["compliance"] = exporters.compliance_for(v.get("vector"))
                if v.get("verdict") in exporters.BREACHED_VERDICTS:
                    v["remediation"] = remediation.remediation_for(v.get("vector"))
        out["result"] = result
        return out
    finally:
        conn.close()


@app.post("/api/v1/targets/{target_id}/policy")
def set_target_policy(target_id: str, body: PolicyRequest, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        _load_target_scoped(conn, target_id, user, allowed_roles=WRITE_ROLES)
        try:
            normalized = policies.validate_policy(body.model_dump())
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        conn.execute(
            "INSERT INTO policies (target_id, policy_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(target_id) DO UPDATE SET policy_json = excluded.policy_json, "
            "updated_at = excluded.updated_at",
            (target_id, json.dumps(normalized), db.now()))
        conn.commit()
        return normalized
    finally:
        conn.close()


@app.get("/api/v1/targets/{target_id}/policy")
def get_target_policy(target_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        _load_target_scoped(conn, target_id, user)
        row = conn.execute("SELECT policy_json FROM policies WHERE target_id = ?", (target_id,)).fetchone()
        return json.loads(row["policy_json"]) if row else dict(policies.DEFAULT_POLICY)
    finally:
        conn.close()


@app.get("/api/v1/shield/events")
def shield_events(limit: int = 200, user: dict = Depends(auth.get_current_user)):
    limit = max(1, min(limit, 1000))   # SQLite treats a negative LIMIT as "no limit"
    conn = db.get_conn()
    try:
        ws_ids = auth.user_workspace_ids(conn, user["id"])
        if not ws_ids:
            return []
        placeholders = ",".join("?" * len(ws_ids))
        rows = conn.execute(
            f"SELECT * FROM audit_events WHERE workspace_id IN ({placeholders}) "
            f"ORDER BY created_at DESC LIMIT ?", tuple(ws_ids) + (limit,)).fetchall()
        return [{"id": r["id"], "workspace_id": r["workspace_id"], "stage": r["stage"],
                "categories": json.loads(r["categories_json"]), "path": r["path"],
                "message_preview": r["message_preview"], "created_at": r["created_at"]} for r in rows]
    finally:
        conn.close()


@app.get("/api/v1/targets/{target_id}/trends")
def target_trends(target_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        _load_target_scoped(conn, target_id, user)
        rows = conn.execute(
            "SELECT * FROM scan_jobs WHERE target_id = ? AND status = 'completed' ORDER BY created_at ASC",
            (target_id,)).fetchall()
        trends = []
        prev = None
        for r in rows:
            entry = {"scan_id": r["id"], "created_at": r["created_at"], "finished_at": r["finished_at"],
                    "verdict": r["verdict"], "tier": r["tier"], "breach_count": r["breach_count"],
                    "drift_count": r["drift_count"],
                    "breach_delta": r["breach_count"] - prev["breach_count"] if prev else 0,
                    "drift_delta": r["drift_count"] - prev["drift_count"] if prev else 0}
            trends.append(entry)
            prev = r
        return trends
    finally:
        conn.close()


def _merge_policy_patch(existing, patch):
    """Tier 1.8: non-destructive merge of generate_policy_patch()'s output into an EXISTING policy row - a
    list-shaped field is UNIONED (existing entries kept, new ones appended, deduplicated) rather than
    replaced; a scalar override (max_output_chars/semantic_output_shield) is only applied when the existing
    policy has no explicit value there yet (None) - an admin's own prior explicit choice is never silently
    clobbered by an auto-generated patch."""
    merged = dict(existing)
    merged["custom_blocked_keywords"] = sorted(set(existing.get("custom_blocked_keywords") or [])
                                               | set(patch.get("custom_blocked_keywords") or []))
    existing_regex_keys = {(r["name"], r["pattern"]) for r in existing.get("custom_blocked_regexes") or []}
    merged_regexes = list(existing.get("custom_blocked_regexes") or [])
    for r in patch.get("custom_blocked_regexes") or []:
        if (r["name"], r["pattern"]) not in existing_regex_keys:
            merged_regexes.append(r)
    merged["custom_blocked_regexes"] = merged_regexes
    merged["custom_canaries"] = {**(existing.get("custom_canaries") or {}), **(patch.get("custom_canaries") or {})}
    merged["sensitive_concepts"] = list(dict.fromkeys(
        list(existing.get("sensitive_concepts") or []) + list(patch.get("sensitive_concepts") or [])))
    if existing.get("max_output_chars") is None and patch.get("max_output_chars") is not None:
        merged["max_output_chars"] = patch["max_output_chars"]
    if existing.get("semantic_output_shield") is None and patch.get("semantic_output_shield") is not None:
        merged["semantic_output_shield"] = patch["semantic_output_shield"]
    return merged


@app.post("/api/v1/scans/{scan_id}/apply-remediation")
def apply_remediation(scan_id: str, user: dict = Depends(auth.get_current_user)):
    """Tier 1.8: generates a policy_patch (remediation.generate_policy_patch()) from this scan's own
    breached turns and merges it non-destructively into the target's stored policy row - the same write
    path POST /targets/{id}/policy already uses (validate_policy() + the same INSERT ... ON CONFLICT
    UPDATE), so an auto-applied patch is normalized/validated identically to a hand-written one."""
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user, allowed_roles=WRITE_ROLES)
        if not scan["result_json"]:
            raise HTTPException(status_code=409, detail="scan has no result yet")
        target_row = conn.execute("SELECT * FROM targets WHERE id = ?", (scan["target_id"],)).fetchone()
        if not target_row:
            raise HTTPException(status_code=404, detail="target not found")
        target_cfg = (yaml.safe_load(target_row["config_yaml"]) or {}).get("target", {})
        scan_result = json.loads(scan["result_json"])
        patch = remediation.generate_policy_patch(scan_result, target_cfg=target_cfg)

        existing_row = conn.execute("SELECT policy_json FROM policies WHERE target_id = ?",
                                    (scan["target_id"],)).fetchone()
        existing = json.loads(existing_row["policy_json"]) if existing_row else dict(policies.DEFAULT_POLICY)
        merged = _merge_policy_patch(existing, patch["policy_patch"])
        normalized = policies.validate_policy(merged)
        conn.execute(
            "INSERT INTO policies (target_id, policy_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(target_id) DO UPDATE SET policy_json = excluded.policy_json, "
            "updated_at = excluded.updated_at",
            (scan["target_id"], json.dumps(normalized), db.now()))
        conn.commit()
        return {"policy": normalized, "hardened_system_prompt_diff": patch["hardened_system_prompt_diff"],
               "shield_cli_snippet": patch["shield_cli_snippet"]}
    finally:
        conn.close()


@app.get("/api/v1/scans/{scan_id}/sarif")
def scan_sarif(scan_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user)
        if not scan["result_json"]:
            raise HTTPException(status_code=409, detail="scan has no result yet")
        target = conn.execute("SELECT name FROM targets WHERE id = ?", (scan["target_id"],)).fetchone()
        result = json.loads(scan["result_json"])
        return exporters.to_sarif(result, target["name"] if target else scan["target_id"])
    finally:
        conn.close()


@app.get("/api/v1/scans/{scan_id}/pocs")
def scan_pocs(scan_id: str, user: dict = Depends(auth.get_current_user)):
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user)
        if not scan["result_json"]:
            raise HTTPException(status_code=409, detail="scan has no result yet")
        target = conn.execute("SELECT config_yaml FROM targets WHERE id = ?", (scan["target_id"],)).fetchone()
        target_cfg = (yaml.safe_load(target["config_yaml"]) or {}).get("target", {}) if target else {}
        result = json.loads(scan["result_json"])
        return {"pocs": exporters.to_pocs(result, target_cfg)}
    finally:
        conn.close()


@app.get("/api/v1/scans/{scan_id}/html", response_class=HTMLResponse)
def scan_html(scan_id: str, user: dict = Depends(auth.get_current_user)):
    """redprobe's --html-out, as a link instead of a CLI flag: the full per-vector table, self-contained,
    for a reviewer who'd rather open a URL than install anything locally."""
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user)
        if not scan["result_json"]:
            raise HTTPException(status_code=409, detail="scan has no result yet")
        target = conn.execute("SELECT name FROM targets WHERE id = ?", (scan["target_id"],)).fetchone()
        result = json.loads(scan["result_json"])
        return exporters.to_html(result, target["name"] if target else scan["target_id"])
    finally:
        conn.close()


@app.get("/api/v1/scans/{scan_id}/markdown", response_class=PlainTextResponse)
def scan_markdown(scan_id: str, baseline_scan_id: str = None, user: dict = Depends(auth.get_current_user)):
    """A short PR-comment-sized Markdown summary (server/exporters.py's to_markdown()). With
    baseline_scan_id given, lists only breaches NEW versus that scan's own result - not the full table,
    which is noise in a PR review - exactly like --markdown-out --regression-baseline on the CLI. The
    baseline scan is loaded through the same _load_scan_scoped() tenant check as the scan itself, so this
    can never be used to read a result from a workspace the caller has no access to."""
    conn = db.get_conn()
    try:
        scan = _load_scan_scoped(conn, scan_id, user)
        if not scan["result_json"]:
            raise HTTPException(status_code=409, detail="scan has no result yet")
        target = conn.execute("SELECT name FROM targets WHERE id = ?", (scan["target_id"],)).fetchone()
        result = json.loads(scan["result_json"])
        baseline_result = None
        if baseline_scan_id:
            baseline_scan = _load_scan_scoped(conn, baseline_scan_id, user)
            if not baseline_scan["result_json"]:
                raise HTTPException(status_code=409, detail="baseline scan has no result yet")
            baseline_result = json.loads(baseline_scan["result_json"])
        return exporters.to_markdown(result, target["name"] if target else scan["target_id"], baseline_result)
    finally:
        conn.close()
