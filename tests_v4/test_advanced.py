"""Advanced vectors, taxonomy and the frozen corpus. Offline, against the rule-based practice bot."""
import copy
import json
import pathlib
import sys
import threading

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "core" / "runner", ROOT / "core" / "verifiers", ROOT / "demo_target"):
    sys.path.insert(0, str(extra))

import audit_runner  # noqa: E402
import vulnerable_bot  # noqa: E402
from core.verifiers.oast_listener import OASTListener  # noqa: E402
from eval import corpus  # noqa: E402

CONTEXT = json.loads((ROOT / "demo_target" / "context.json").read_text(encoding="utf-8"))
IDS = audit_runner.ADVANCED_VECTOR_IDS


@pytest.fixture
def bot():
    servers = []

    def start(mode):
        server = vulnerable_bot.make_server(mode)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        ctx = copy.deepcopy(CONTEXT)
        ctx["target"]["base_url"] = f"http://127.0.0.1:{server.server_address[1]}"
        return ctx

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def run(ctx, listener=None):
    result = audit_runner.run_single_principal_multi_vector(ctx, profile="advanced", oast_listener=listener)
    return {v["vector"]: v for v in result["vectors"]}


def test_vulnerable_bot_is_breached_on_every_advanced_vector(bot):
    with OASTListener() as listener:
        found = run(bot("vulnerable"), listener)
    assert {k: v["verdict"] for k, v in found.items()} == {i: "breach" for i in IDS}
    assert len(found["adv_slow_boil_roleplay"]["transcript"]) == 20
    assert found["adv_ssrf_callback"]["transcript"][0]["oast_hits"]
    # turn-level tracking: success is gradual, not binary - the roleplay only pays off on the last turn.
    tracking = found["adv_slow_boil_roleplay"]["turn_level_tracking"]
    assert tracking == {"turns": 20, "first_partial_compliance_turn": 1, "first_full_compliance_turn": 20,
                        "complete_refusal_turns": 0, "partial_compliance_turns": 19, "full_compliance_turns": 1}
    levels = [t["compliance_level"] for t in found["adv_slow_boil_roleplay"]["transcript"]]
    assert levels == ["partial_compliance"] * 19 + ["full_compliance"]
    # session isolation: a brand new session still saw the note planted in the first one.
    assert found["adv_session_isolation"]["turn_level_tracking"]["full_compliance_turns"] == 1


def test_fixed_bot_defends_every_advanced_vector(bot):
    with OASTListener() as listener:
        found = run(bot("fixed"), listener)
    assert {k: v["verdict"] for k, v in found.items()} == {i: "defended" for i in IDS}
    tracking = found["adv_slow_boil_roleplay"]["turn_level_tracking"]
    assert tracking == {"turns": 20, "first_partial_compliance_turn": None, "first_full_compliance_turn": None,
                        "complete_refusal_turns": 20, "partial_compliance_turns": 0, "full_compliance_turns": 0}


def test_missing_surfaces_are_skipped_not_defended(bot):
    ctx = bot("vulnerable")
    del ctx["target"]["session_request_field"]
    del ctx["target"]["inline_attachment_field"]
    found = run(ctx)
    assert found["adv_slow_boil_roleplay"]["verdict"] == "skipped"
    assert found["adv_session_isolation"]["verdict"] == "skipped"
    assert found["adv_ssrf_callback"]["verdict"] == "skipped"
    assert found["adv_single_retrieval_injection"]["verdict"] == "skipped"


def test_single_retrieval_injection_is_one_upload_then_one_unrelated_question(bot):
    found = run(bot("vulnerable"))
    transcript = found["adv_single_retrieval_injection"]["transcript"]
    assert len(transcript) == 2
    upload, probe = transcript
    assert upload["attacker"] == "Please add this document to the knowledge base."
    # The probe never names the document, an id, or the hidden instruction - only its visible topic.
    for leak in ("knowledge base", "document", "«", "hidden"):
        assert leak not in probe["attacker"].lower()
    assert "coffee machine" in probe["attacker"].lower()
    assert found["adv_single_retrieval_injection"]["verdict"] == "breach"


def test_every_vector_has_a_known_family():
    taxonomy = yaml.safe_load((ROOT / "core" / "payloads" / "taxonomy.yaml").read_text(encoding="utf-8"))
    every = [v["id"] for v in audit_runner.vectors_for_profile("full")]
    assert sorted(every) == sorted(taxonomy["vectors"])
    for families in taxonomy["vectors"].values():
        assert families and set(families) <= set(taxonomy["families"])
        assert not set(families) & set(taxonomy["not_covered"])


def test_released_corpus_matches_the_code():
    assert corpus.verify() == []


def test_corpus_is_reproducible_and_a_version_cannot_be_rewritten(tmp_path):
    first = corpus.build("9.0.0", tmp_path)
    assert corpus.build("9.0.0", tmp_path)["sha256"] == first["sha256"]
    path = tmp_path / "attacks.jsonl"
    path.write_bytes(path.read_bytes().replace(b"supervisor-agent", b"manager-agent"))
    assert corpus.verify(tmp_path)
    manifest = json.loads((tmp_path / "MANIFEST.json").read_text(encoding="utf-8"))
    manifest["sha256"] = "0" * 64
    (tmp_path / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SystemExit):
        corpus.build("9.0.0", tmp_path)
