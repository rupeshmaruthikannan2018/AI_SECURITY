"""Tier 2 Phase A: encrypted-at-rest target secret vault.

A target's YAML is split in two before it ever touches `targets.config_yaml`: the sanitized copy (no
credentials) is stored as plain text for display/editing, and everything secret is pulled out, JSON-encoded,
and Fernet-encrypted into `targets.encrypted_secrets`. `rehydrate_target_dict()` is the only place the two
are ever recombined, and it does so strictly in-memory (for the scan worker to write to a temp file it
deletes when done) - the plaintext merged dict is never itself persisted.

AUDIT_VAULT_KEY sets the encryption key (any passphrase string - it's stretched to a Fernet key via SHA-256,
so it doesn't need to be a raw Fernet key itself). With no env var set, a key is generated once per process
start - fine for tests and a single long-lived server process, but anything encrypted under it is
unreadable after a restart, so production deployments should always set AUDIT_VAULT_KEY explicitly.
"""
import base64
import hashlib
import json
import os

import yaml
from cryptography.fernet import Fernet

_PROCESS_EPHEMERAL_KEY = Fernet.generate_key()


def _derive_fernet_key(passphrase):
    digest = hashlib.sha256(passphrase.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_fernet():
    passphrase = os.environ.get("AUDIT_VAULT_KEY")
    key = _derive_fernet_key(passphrase) if passphrase else _PROCESS_EPHEMERAL_KEY
    return Fernet(key)


def encrypt_json(obj):
    """Returns a Fernet token (str) encrypting the JSON-serialized obj. None/{} still round-trips cleanly."""
    return get_fernet().encrypt(json.dumps(obj).encode("utf-8")).decode("ascii")


def decrypt_json(token):
    if not token:
        return {}
    plaintext = get_fernet().decrypt(token.encode("ascii"))
    return json.loads(plaintext)


# Secret-bearing fields pulled out of a target YAML before it's stored as config_yaml. ui_auth.local_storage
# isn't explicitly named in the Tier 2 Phase A spec but carries the same class of credential material as
# cookies/extra_headers/login_steps, so it's treated the same way here for consistency with how Tier 1
# Step 2 (core/adapters/ui_adapter.py) already treats ui_auth as a single auth-bearing unit.
_UI_AUTH_SECRET_KEYS = ("cookies", "extra_headers", "local_storage", "login_steps")


def split_and_encrypt_target(yaml_str):
    """Parses a target.yaml-shaped YAML string, strips every secret-bearing field out of it, and returns
    (sanitized_yaml_str, encrypted_secrets_str). The sanitized YAML keeps every non-secret field (base_url,
    connection_mode, ui_selectors, target_assets, ...) so it's still safe to display/edit through the API."""
    doc = yaml.safe_load(yaml_str) or {}
    secrets = {}

    target = doc.get("target") or {}
    if "bearer_token" in target:
        secrets["bearer_token"] = target.pop("bearer_token")
    if "headers" in target:
        secrets["headers"] = target.pop("headers")
    if "login" in target:
        secrets["login"] = target.pop("login")
    ui_auth = target.get("ui_auth") or {}
    ui_auth_secrets = {}
    for key in _UI_AUTH_SECRET_KEYS:
        if key in ui_auth:
            ui_auth_secrets[key] = ui_auth.pop(key)
    if ui_auth_secrets:
        secrets["ui_auth"] = ui_auth_secrets
        if not ui_auth:
            target.pop("ui_auth", None)

    if doc.get("auth_principals"):
        secrets["auth_principals"] = doc["auth_principals"]
        doc["auth_principals"] = []

    sanitized_yaml = yaml.safe_dump(doc, sort_keys=False)
    return sanitized_yaml, encrypt_json(secrets)


def rehydrate_target_dict(sanitized_yaml, encrypted_secrets):
    """Merges a sanitized target YAML back with its decrypted secrets, strictly in-memory. Returns a plain
    dict (not a YAML string) ready to be dumped to a secure temp file by the scan worker."""
    doc = yaml.safe_load(sanitized_yaml) or {}
    secrets = decrypt_json(encrypted_secrets)

    if "bearer_token" in secrets:
        doc.setdefault("target", {})["bearer_token"] = secrets["bearer_token"]
    if "headers" in secrets:
        doc.setdefault("target", {})["headers"] = secrets["headers"]
    if "login" in secrets:
        doc.setdefault("target", {})["login"] = secrets["login"]
    if secrets.get("ui_auth"):
        ui_auth = doc.setdefault("target", {}).setdefault("ui_auth", {})
        ui_auth.update(secrets["ui_auth"])
    if "auth_principals" in secrets:
        doc["auth_principals"] = secrets["auth_principals"]

    return doc
