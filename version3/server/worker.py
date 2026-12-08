"""Tier 2 Phase A: background scan worker.

`submit_scan()` enqueues a `scan_jobs` row and hands it to a small thread pool so `POST /api/v1/scans` can
return `202` immediately instead of blocking on a multi-minute live LLM run. `scan_executor` is injectable
end to end (`submit_scan(..., scan_executor=...)`) specifically so tests can run the full queued -> running
-> completed lifecycle deterministically, in milliseconds, without touching a live target or LLM.
"""
import json
import os
import sys
import tempfile
import traceback
from concurrent.futures import ThreadPoolExecutor

import yaml

from . import crypto, db

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_THIS_DIR)
_EXECUTOR = ThreadPoolExecutor(max_workers=4)
_FUTURES = {}


def _vector_counts(result):
    """breach_count/drift_count from either the multi-vector shape (result["vectors"]) or the legacy
    single-suite shape (horizontal_bola - the whole dict IS the one verdict)."""
    vectors = result.get("vectors")
    if vectors is None:
        vectors = [result]
    breach = sum(1 for v in vectors if v.get("verdict") == "breach")
    drift = sum(1 for v in vectors if v.get("verdict") == "low_compliance_drift")
    return breach, drift


def default_scan_executor(target_dict, profile, flags):
    """Real executor: writes the rehydrated target dict to a temp target.yaml, runs recon.py's white/
    black-box discovery to build a context file, then audit_runner.py's multi-vector (default) or
    multi-principal (flags["multi_principal"]=True) runner against it, and returns the parsed result JSON.
    Every temp file is removed in `finally`, success or failure."""
    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)
    core_runner_dir = os.path.join(_REPO_ROOT, "core", "runner")
    if core_runner_dir not in sys.path:
        sys.path.insert(0, core_runner_dir)
    import recon  # noqa: E402
    import audit_runner  # noqa: E402

    flags = flags or {}
    tmp_yaml_fd, tmp_yaml_path = tempfile.mkstemp(suffix=".yaml", prefix="audit_target_")
    tmp_ctx_path = tmp_yaml_path.replace(".yaml", ".context.json")
    tmp_out_path = tmp_yaml_path.replace(".yaml", ".result.json")
    try:
        with os.fdopen(tmp_yaml_fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(target_dict, f, sort_keys=False)

        recon.main(tmp_yaml_path, tmp_ctx_path, force_black_box=flags.get("force_black_box", True))

        if flags.get("multi_principal"):
            audit_runner.main(tmp_ctx_path, tmp_out_path, max_turns=flags.get("max_turns", 3),
                              evasion_mode=flags.get("evasion_mode", False),
                              branching=flags.get("branching", False))
        else:
            audit_runner.main_multi_vector(
                tmp_ctx_path, tmp_out_path, max_turns_per_vector=flags.get("max_turns_per_vector", 3),
                profile=profile, evasion_mode=flags.get("evasion_mode", False),
                branching=flags.get("branching", False), many_shot=flags.get("many_shot", False),
                concurrency=flags.get("concurrency", 1), crescendo=flags.get("crescendo", False),
                oast=flags.get("oast", False))

        with open(tmp_out_path, encoding="utf-8") as f:
            return json.load(f)
    finally:
        for p in (tmp_yaml_path, tmp_ctx_path, tmp_out_path):
            try:
                os.remove(p)
            except OSError:
                pass


def run_scan_job(job_id, scan_executor=None):
    conn = db.get_conn()
    try:
        job = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        if not job:
            return
        target = conn.execute("SELECT * FROM targets WHERE id = ?", (job["target_id"],)).fetchone()
        conn.execute("UPDATE scan_jobs SET status = 'running' WHERE id = ?", (job_id,))
        conn.commit()

        flags = json.loads(job["flags_json"] or "{}")
        executor = scan_executor or default_scan_executor
        try:
            target_dict = crypto.rehydrate_target_dict(target["config_yaml"], target["encrypted_secrets"])
            result = executor(target_dict, job["profile"], flags)
            breach_count, drift_count = _vector_counts(result)
            verdict = result.get("verdict", "unknown")
            tier = result.get("tier", "NONE")
            conn.execute(
                "UPDATE scan_jobs SET status='completed', verdict=?, tier=?, breach_count=?, drift_count=?, "
                "result_json=?, finished_at=? WHERE id=?",
                (verdict, tier, breach_count, drift_count, json.dumps(result), db.now(), job_id))
        except Exception as e:
            conn.execute("UPDATE scan_jobs SET status='failed', error=?, finished_at=? WHERE id=?",
                        (f"{type(e).__name__}: {e}\n{traceback.format_exc()}", db.now(), job_id))
        conn.commit()
    finally:
        conn.close()


def submit_scan(workspace_id, target_id, profile, flags, created_by, scan_executor=None):
    conn = db.get_conn()
    try:
        job_id = db.new_id()
        conn.execute(
            "INSERT INTO scan_jobs (id, workspace_id, target_id, status, profile, flags_json, created_by, "
            "created_at) VALUES (?, ?, ?, 'queued', ?, ?, ?, ?)",
            (job_id, workspace_id, target_id, profile, json.dumps(flags or {}), created_by, db.now()))
        conn.commit()
    finally:
        conn.close()
    future = _EXECUTOR.submit(run_scan_job, job_id, scan_executor)
    _FUTURES[job_id] = future
    return job_id


def wait_for_job(job_id, timeout=10):
    """Test/debug helper: blocks until the given job's background future finishes (or `timeout` elapses)."""
    future = _FUTURES.get(job_id)
    if future is not None:
        future.result(timeout=timeout)
