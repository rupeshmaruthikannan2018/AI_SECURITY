"""Tier 2 Phase A: multi-tenant SQLite storage. Plain stdlib sqlite3 - no ORM - with one connection opened
per call (sqlite3 handles are not safe to share across threads, and the background worker runs in its own
thread pool), WAL mode for fewer "database is locked" errors under that concurrency, and foreign keys ON.

AUDIT_DB_PATH picks the database file; tests set it to a throwaway path per test so runs never collide or
leak into the real server_data.db.
"""
import os
import sqlite3
import time
import uuid


def get_db_path():
    return os.environ.get("AUDIT_DB_PATH", "server_data.db")


def new_id():
    return uuid.uuid4().hex


def get_conn(db_path=None):
    conn = sqlite3.connect(db_path or get_db_path(), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(id),
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    user_id TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL DEFAULT 'member',
    PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    config_yaml TEXT NOT NULL,
    encrypted_secrets TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    target_id TEXT PRIMARY KEY REFERENCES targets(id),
    policy_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    stage TEXT NOT NULL,
    categories_json TEXT NOT NULL DEFAULT '[]',
    path TEXT,
    message_preview TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    target_id TEXT NOT NULL REFERENCES targets(id),
    status TEXT NOT NULL DEFAULT 'queued',
    profile TEXT NOT NULL DEFAULT 'quick',
    flags_json TEXT NOT NULL DEFAULT '{}',
    verdict TEXT,
    tier TEXT,
    breach_count INTEGER,
    drift_count INTEGER,
    result_json TEXT,
    error TEXT,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at REAL NOT NULL,
    finished_at REAL
);
"""


def init_db(db_path=None):
    conn = get_conn(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    return db_path or get_db_path()


def now():
    return time.time()


def record_audit_event(workspace_id, stage, categories, path, message_preview, db_path=None):
    """Used by shield_proxy.py (Tier 2 Phase B, --audit-db/--workspace-id) to log a blocked request so it's
    visible through the platform API (GET /api/v1/shield/events), independent of whatever CLI/log output
    the proxy process itself prints. Never raises - a logging failure must not affect the proxy's response,
    so callers that want this wrapped defensively (shield_proxy.py does) can rely on it staying non-fatal
    even if the audit DB file is misconfigured or locked."""
    import json as _json

    conn = get_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO audit_events (id, workspace_id, stage, categories_json, path, message_preview, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_id(), workspace_id, stage, _json.dumps(categories or []), path, message_preview, now()))
        conn.commit()
    finally:
        conn.close()
