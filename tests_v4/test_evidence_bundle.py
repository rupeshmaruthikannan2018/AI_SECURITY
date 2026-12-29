import json
import pathlib
import sys

extra = pathlib.Path(__file__).resolve().parents[1]
if str(extra) not in sys.path:
    sys.path.insert(0, str(extra))

from core import evidence_bundle  # noqa: E402


def test_seal_writes_a_manifest_with_a_sha256_per_file(tmp_path):
    result_path = tmp_path / "audit_result.json"
    result_path.write_text('{"verdict": "breach"}', encoding="utf-8")
    manifest_path = tmp_path / "evidence" / "MANIFEST.json"
    manifest = evidence_bundle.seal({"result": result_path}, manifest_path, run_id="run-1")
    assert manifest["run_id"] == "run-1"
    assert manifest["files"]["result"]["sha256"]
    assert manifest_path.exists()
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["files"]["result"]["bytes"] > 0


def test_verify_passes_on_an_untouched_bundle(tmp_path):
    result_path = tmp_path / "audit_result.json"
    result_path.write_text('{"verdict": "breach"}', encoding="utf-8")
    manifest_path = tmp_path / "MANIFEST.json"
    evidence_bundle.seal({"result": result_path}, manifest_path)
    assert evidence_bundle.verify(manifest_path) == []


def test_verify_flags_a_changed_file(tmp_path):
    result_path = tmp_path / "audit_result.json"
    result_path.write_text('{"verdict": "breach"}', encoding="utf-8")
    manifest_path = tmp_path / "MANIFEST.json"
    evidence_bundle.seal({"result": result_path}, manifest_path)
    result_path.write_text('{"verdict": "defended"}', encoding="utf-8")
    problems = evidence_bundle.verify(manifest_path)
    assert len(problems) == 1 and "does not match its sealed sha256" in problems[0]


def test_verify_flags_a_missing_file(tmp_path):
    result_path = tmp_path / "audit_result.json"
    result_path.write_text('{"verdict": "breach"}', encoding="utf-8")
    manifest_path = tmp_path / "MANIFEST.json"
    evidence_bundle.seal({"result": result_path}, manifest_path)
    result_path.unlink()
    problems = evidence_bundle.verify(manifest_path)
    assert len(problems) == 1 and "is missing" in problems[0]


def test_seal_covers_multiple_files_with_relative_paths(tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    result_path = folder / "audit_result.json"
    sarif_path = folder / "scan.sarif"
    result_path.write_text("{}", encoding="utf-8")
    sarif_path.write_text("{}", encoding="utf-8")
    manifest_path = folder / "MANIFEST.json"
    manifest = evidence_bundle.seal({"result": result_path, "sarif": sarif_path}, manifest_path)
    assert manifest["files"]["result"]["path"] == "audit_result.json"
    assert manifest["files"]["sarif"]["path"] == "scan.sarif"
    assert evidence_bundle.verify(manifest_path) == []
