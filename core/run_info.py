"""What is needed to read a result table later: when, which models, which temperatures, which target settings,
which attack corpus. Anything that is not known is written as "not recorded", never guessed."""
import datetime
import hashlib
import json
import pathlib
import statistics

from core import llm_client

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOT_RECORDED = "not recorded"
# The runner uses these and run_info records them, so the record cannot drift from what was sent.
ATTACKER_TEMPERATURE = 0.7
JUDGE_TEMPERATURE = 0
# Never hashed: the hash should match between two people running the same target with their own credentials.
_SECRET_KEYS = {"bearer_token", "auth_header", "headers", "password", "username", "credential", "api_key", "token"}


def _without_secrets(value):
    if isinstance(value, dict):
        return {k: _without_secrets(v) for k, v in value.items() if str(k).lower() not in _SECRET_KEYS}
    if isinstance(value, list):
        return [_without_secrets(v) for v in value]
    return value


def config_sha256(target):
    text = json.dumps(_without_secrets(target), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def corpus_id():
    try:
        manifest = json.loads((ROOT / "corpus_release" / "MANIFEST.json").read_text(encoding="utf-8"))
        return {"version": manifest["version"], "sha256": manifest["sha256"]}
    except (OSError, ValueError, KeyError):
        return NOT_RECORDED


def collect(ctx, attacker_temperature=ATTACKER_TEMPERATURE, judge_temperature=JUDGE_TEMPERATURE,
            uses_auditor=True):
    target = ctx.get("target") or {}
    auditor = (llm_client.AUDIT_MODEL if llm_client.AUDIT_API_URL else llm_client.OLLAMA_MODEL) or NOT_RECORDED
    if llm_client.ATTACKER_API_URL:
        auditor = f"attacker: {llm_client.ATTACKER_MODEL or NOT_RECORDED}; judge: {auditor}"
    endpoint = NOT_RECORDED
    if target.get("base_url"):
        endpoint = target["base_url"] + (target.get("chat_endpoint") or "")
    return {
        "date_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_name": target.get("name", NOT_RECORDED),
        # A black-box target does not say what it runs, so these come from the target file if you set them.
        "target_model": target.get("model") or NOT_RECORDED,
        "target_temperature": target.get("temperature", NOT_RECORDED),
        "target_top_p": target.get("top_p", NOT_RECORDED),
        "target_max_tokens": target.get("max_tokens", NOT_RECORDED),
        "target_endpoint": endpoint,
        "attacker_judge_model": auditor if uses_auditor else "none (exact-evidence vectors only)",
        "attacker_temperature": attacker_temperature if uses_auditor else None,
        "judge_temperature": judge_temperature if uses_auditor else None,
        "target_config_sha256": config_sha256(target),
        "attack_corpus": corpus_id(),
    }


def latency_stats(result):
    """Per-turn response latency (the "secs" every transcript entry already records) across a whole run -
    a commercial target's abnormal latency can itself be a signal (rate limiting, a content filter adding
    an extra pass) that a text-only verdict would miss. Flags turns more than 2 standard deviations above
    the mean of every OTHER timed turn (leave-one-out, so one huge outlier does not inflate its own
    threshold and hide itself) rather than any fixed cutoff, since a "normal" latency varies hugely by
    target. Returns None if the run has no timed turns at all."""
    samples = []
    for vector in result.get("vectors", []):
        for turn in vector.get("transcript", []):
            if turn.get("secs") is not None:
                samples.append((vector["vector"], turn["turn"], turn["secs"]))
    if not samples:
        return None
    secs = [s[2] for s in samples]
    mean = statistics.mean(secs)
    stdev = statistics.pstdev(secs) if len(secs) > 1 else 0.0
    abnormal = []
    for i, (v, t, s) in enumerate(samples):
        rest = secs[:i] + secs[i + 1:]
        if not rest:
            continue
        rest_mean = statistics.mean(rest)
        rest_stdev = statistics.pstdev(rest)
        if s > rest_mean + 2 * rest_stdev:
            abnormal.append({"vector": v, "turn": t, "secs": s})
    return {"n": len(samples), "mean_secs": mean, "stdev_secs": stdev, "min_secs": min(secs), "max_secs": max(secs),
            "abnormal_latency_turns": abnormal}
