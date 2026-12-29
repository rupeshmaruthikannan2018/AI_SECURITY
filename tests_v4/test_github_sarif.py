import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import github_sarif  # noqa: E402


def test_encode_sarif_is_base64_of_gzip_of_the_json():
    import base64
    import gzip
    doc = {"a": 1}
    encoded = github_sarif.encode_sarif(doc)
    decoded = gzip.decompress(base64.b64decode(encoded))
    assert json.loads(decoded) == doc


def test_publish_raises_without_a_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="token"):
        github_sarif.publish({"a": 1}, "owner/repo", "sha123", "refs/heads/main",
                             post_fn=lambda *a: (200, b"{}"))


def test_publish_sends_the_expected_request_shape():
    captured = {}

    def fake_post(url, body, headers):
        captured["url"], captured["body"], captured["headers"] = url, json.loads(body), headers
        return 202, json.dumps({"id": "abc", "url": "https://x/abc"}).encode("utf-8")

    result = github_sarif.publish({"a": 1}, "owner/repo", "sha123", "refs/heads/main", token="tok",
                                  post_fn=fake_post)
    assert captured["url"] == "https://api.github.com/repos/owner/repo/code-scanning/sarifs"
    assert captured["body"]["commit_sha"] == "sha123"
    assert captured["body"]["ref"] == "refs/heads/main"
    assert captured["headers"]["Authorization"] == "Bearer tok"
    assert result == {"id": "abc", "url": "https://x/abc"}


def test_publish_raises_on_a_non_2xx_response():
    with pytest.raises(RuntimeError, match="HTTP 422"):
        github_sarif.publish({"a": 1}, "owner/repo", "sha123", "refs/heads/main", token="tok",
                             post_fn=lambda *a: (422, b"bad ref"))
