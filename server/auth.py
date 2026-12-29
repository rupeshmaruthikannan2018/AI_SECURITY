"""Tier 2 Phase A: password hashing, stateless signed bearer tokens, and tenant-isolation helpers.

Tokens are intentionally NOT JWT - a plain HMAC-SHA256-signed `base64url(payload).base64url(signature)`
pair is enough here (fixed claim shape, one signing key, no algorithm-confusion surface) and avoids pulling
in a JWT library for a single-service, single-signing-key use case.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time

from fastapi import Header, HTTPException

from . import db

TOKEN_TTL_SECONDS = 7 * 24 * 3600


_PROCESS_SECRET = secrets.token_hex(32)
_warned = False


def _auth_secret():
    """AUDIT_AUTH_SECRET, else a random per-process key: nobody can forge tokens with a key read from
    the source, at the cost of logins ending when the server restarts."""
    global _warned
    configured = os.environ.get("AUDIT_AUTH_SECRET")
    if configured:
        return configured
    if not _warned:
        logging.getLogger("auth").warning("AUDIT_AUTH_SECRET is not set; using a temporary random key")
        _warned = True
    return _PROCESS_SECRET


def hash_password(password, salt=None):
    salt = salt or os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password, stored_hash):
    try:
        salt, _ = stored_hash.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored_hash)


def _b64url(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


def _b64url_decode(s):
    padded = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def create_token(user_id, ttl_seconds=TOKEN_TTL_SECONDS):
    payload = {"uid": user_id, "exp": time.time() + ttl_seconds}
    payload_b64 = _b64url(json.dumps(payload).encode("utf-8"))
    sig = hmac.new(_auth_secret().encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url(sig)}"


def verify_token(token):
    """Returns the decoded payload dict, or None if the token is malformed, unsigned by us, or expired."""
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(_auth_secret().encode("utf-8"), payload_b64.encode("ascii"),
                                hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_decode(sig_b64), expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


def get_current_user(authorization: str = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing or malformed Authorization header")
    payload = verify_token(authorization[len("Bearer "):])
    if not payload:
        raise HTTPException(status_code=401, detail="invalid or expired token")
    conn = db.get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (payload["uid"],)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="user no longer exists")
    return dict(row)


def user_workspace_ids(conn, user_id):
    rows = conn.execute(
        "SELECT id FROM workspaces WHERE owner_id = ? "
        "UNION SELECT workspace_id FROM workspace_members WHERE user_id = ?", (user_id, user_id)).fetchall()
    return {r[0] for r in rows}


def user_role_in_workspace(conn, workspace_id, user_id):
    """Returns 'admin'/'member'/'viewer', or None if the user isn't a member/owner at all. The workspace's
    own owner_id always counts as 'admin' (Tier 2.5 RBAC) regardless of what - if anything - their
    workspace_members row says, since ownership is a stronger claim than any assignable role."""
    ws = conn.execute("SELECT owner_id FROM workspaces WHERE id = ?", (workspace_id,)).fetchone()
    if not ws:
        return None
    if ws["owner_id"] == user_id:
        return "admin"
    row = conn.execute("SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?",
                      (workspace_id, user_id)).fetchone()
    return row["role"] if row else None


def require_workspace_access(conn, workspace_id, user, allowed_roles=None):
    """Raises 404 (never 403 - tenant isolation should not even confirm the workspace exists to an
    outsider) if `user` isn't a member/owner of `workspace_id` at all. If `allowed_roles` is given (e.g.
    {"admin", "member"}) and the user's actual role isn't one of them, raises 403 instead - at that point
    the caller is already a known member, so confirming the workspace's existence is no longer a tenant-
    isolation leak, just an ordinary permission check. Returns the user's role on success."""
    role = user_role_in_workspace(conn, workspace_id, user["id"])
    if role is None:
        raise HTTPException(status_code=404, detail="not found")
    if allowed_roles is not None and role not in allowed_roles:
        raise HTTPException(status_code=403,
                            detail=f"role '{role}' may not perform this action (requires one of "
                                  f"{sorted(allowed_roles)})")
    return role
