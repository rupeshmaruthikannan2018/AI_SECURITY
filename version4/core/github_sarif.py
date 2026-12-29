"""Publishes a SARIF report directly to GitHub's Code Scanning API (POST /repos/{owner}/{repo}/code-
scanning/sarifs) instead of only writing a local file for a separate upload-sarif Action step - this is
what "publish SARIF to GitHub Code Scanning directly" means: one fewer moving part in CI, no dependency
on github/codeql-action/upload-sarif being wired up correctly downstream of this tool.

Needs a repo ("owner/name"), a commit sha, a ref (GitHub's exact shape, e.g. "refs/heads/main" or
"refs/pull/123/merge" - never a bare branch name), and a token (GITHUB_TOKEN by default) with
security-events: write scope.
"""
import base64
import gzip
import json
import os
import urllib.error
import urllib.request


def encode_sarif(sarif_doc):
    """GitHub requires the SARIF body gzip-compressed, then base64-encoded."""
    raw = json.dumps(sarif_doc).encode("utf-8")
    return base64.b64encode(gzip.compress(raw)).decode("ascii")


def _default_post(url, body, headers):
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def publish(sarif_doc, repo, commit_sha, ref, token=None, api_base="https://api.github.com", post_fn=None):
    """repo: "owner/name". post_fn (default None - a real HTTPS POST): injected as (url, body, headers)
    -> (status_code, raw_response_bytes), so this is unit-testable without a network call or a real
    GitHub token. Raises RuntimeError on a missing token or a non-2xx response (the caller decides
    whether that should fail the build - see audit_runner.py's apply_sarif_and_gate(), which treats an
    upload failure as a warning, not a gate failure, since the SARIF file itself was still written
    locally either way). Returns the API's own parsed JSON response (an "id" and a "url" to poll for
    processing status) on success."""
    token = token or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("no GitHub token given (pass token= or set GITHUB_TOKEN)")
    body = json.dumps({"commit_sha": commit_sha, "ref": ref, "sarif": encode_sarif(sarif_doc),
                       "tool_name": "ai-security"}).encode("utf-8")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
              "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"}
    status, raw = (post_fn or _default_post)(f"{api_base}/repos/{repo}/code-scanning/sarifs", body, headers)
    if status >= 300:
        raise RuntimeError(f"GitHub Code Scanning upload failed: HTTP {status}: {raw[:500]!r}")
    return json.loads(raw.decode("utf-8"))
