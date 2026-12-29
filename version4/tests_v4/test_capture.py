"""core/capture.py: building a target YAML from one captured HTTP request."""
import json

import pytest
import yaml

from core import capture

RAW_REQUEST = """POST /api/chat HTTP/1.1
Host: chatbot.example.com
Content-Type: application/json
Authorization: Bearer abc123.def456
Cookie: session=xyz
Content-Length: 61

{"message": "what are your hours", "session_id": "", "k": 1}"""

CURL_REQUEST = """curl 'https://chatbot.example.com/api/chat' \\
  -H 'Content-Type: application/json' \\
  -H 'Authorization: Bearer abc123.def456' \\
  --data-raw '{"message": "what are your hours", "session_id": "", "k": 1}'"""


def test_parses_a_raw_http_request():
    method, url, headers, body = capture.parse_raw_http(RAW_REQUEST)
    assert (method, url) == ("POST", "https://chatbot.example.com/api/chat")
    assert headers["Authorization"] == "Bearer abc123.def456"
    assert json.loads(body)["message"] == "what are your hours"


def test_parses_a_curl_command():
    method, url, headers, body = capture.parse(CURL_REQUEST)
    assert (method, url) == ("POST", "https://chatbot.example.com/api/chat")
    assert headers["Authorization"] == "Bearer abc123.def456"
    assert json.loads(body)["k"] == 1


def test_a_request_line_with_no_host_header_needs_a_full_url():
    with pytest.raises(capture.CaptureError):
        capture.parse_raw_http("POST /api/chat HTTP/1.1\nContent-Type: application/json\n\n{}")


def test_scheme_comment_is_honoured():
    text = "# scheme: http\n" + RAW_REQUEST
    _, url, _, _ = capture.parse_raw_http(text)
    assert url.startswith("http://")


def test_find_message_field_exact_then_contains_then_ambiguous():
    body = {"message": "hello there", "meta": {"echo": "hello there"}}
    assert capture.find_message_field({"message": "hello there"}, "hello there") == "message"
    with pytest.raises(capture.CaptureError):
        capture.find_message_field(body, "hello there")
    with pytest.raises(capture.CaptureError):
        capture.find_message_field({"a": "x"}, "not present")


def test_find_message_field_works_at_any_depth():
    body = {"input": {"messages": [{"role": "user", "content": "unique phrase here"}]}}
    assert capture.find_message_field(body, "unique phrase here") == "input.messages.0.content"


def test_build_request_template_only_replaces_the_message_field():
    body = {"message": "my test text", "k": 1}
    template = capture.build_request_template(body, "message")
    assert template == {"message": "{message}", "k": 1}
    assert body["message"] == "my test text"   # the input is not mutated


def test_guess_response_field_from_a_sample_reply():
    sample = {"answer": "the office is open 9 to 5", "id": "r1"}
    assert capture.guess_response_field(sample, "office is open") == "answer"
    assert capture.guess_response_field(sample, None) == "answer"   # only one string long enough to be a reply
    assert capture.guess_response_field(None, "x") is None
    ambiguous = {"a": "a reasonably long string one", "b": "a reasonably long string two"}
    assert capture.guess_response_field(ambiguous, None) is None


def test_headers_section_drops_hop_by_hop_and_pulls_out_a_bearer_token():
    headers = {"Host": "x", "Content-Length": "61", "Content-Type": "application/json",
              "Authorization": "Bearer abc123", "X-Session": "s1"}
    kept, bearer, warnings = capture.headers_section(headers, set())
    assert kept == {"X-Session": "s1"} and bearer == "abc123"
    assert any("bearer_token" in w for w in warnings)


def test_keep_header_overrides_a_default_drop():
    kept, _, _ = capture.headers_section({"Content-Type": "text/xml", "Host": "x"}, {"content-type"})
    assert kept == {"Content-Type": "text/xml"}   # Host still drops; it is never in keep_as_is's gift


def test_headers_section_keeps_a_cookie_and_warns():
    kept, bearer, warnings = capture.headers_section({"Cookie": "session=xyz"}, set())
    assert kept == {"Cookie": "session=xyz"} and bearer is None
    assert any("Cookie" in w and "expire" in w for w in warnings)


def test_build_target_end_to_end():
    method, url, headers, body = capture.parse(RAW_REQUEST)
    doc, warnings = capture.build_target(method, url, headers, body, message="what are your hours",
                                         sample_reply_text='{"answer": "9 to 5, Monday to Friday"}')
    target = doc["target"]
    assert target["base_url"] == "https://chatbot.example.com"
    assert target["chat_endpoint"] == "/api/chat"
    assert target["request_template"] == {"message": "{message}", "session_id": "", "k": 1}
    assert target["bearer_token"] == "abc123.def456"
    assert target["response_field"] == "answer"
    assert "headers" not in target or "Authorization" not in target["headers"]
    assert any("bearer_token" in w for w in warnings)
    yaml.safe_dump(doc)   # round-trips as plain YAML, nothing fancy left in it


def test_build_target_refuses_a_non_post_request():
    with pytest.raises(capture.CaptureError):
        capture.build_target("GET", "https://x/y", {}, None, message="m")


def test_build_target_refuses_a_non_json_body():
    with pytest.raises(capture.CaptureError):
        capture.build_target("POST", "https://x/y", {}, "message=hi&k=1", message="hi")


def test_build_target_without_a_message_is_refused():
    with pytest.raises(capture.CaptureError):
        capture.build_target("POST", "https://x/y", {}, '{"message": "hi"}')


def test_build_target_without_a_sample_reply_leaves_response_field_for_the_user():
    method, url, headers, body = capture.parse(RAW_REQUEST)
    doc, warnings = capture.build_target(method, url, headers, body, message="what are your hours")
    assert "FILL IN" in doc["target"]["response_field"]
    assert any("response_field" in w for w in warnings)


def test_cli_writes_a_usable_target_file(tmp_path):
    request_file = tmp_path / "request.txt"
    request_file.write_text(RAW_REQUEST, encoding="utf-8")
    out = tmp_path / "captured.yaml"
    capture.main([str(request_file), "--out", str(out), "--message", "what are your hours"])
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["target"]["chat_endpoint"] == "/api/chat"
    from core.adapters.rest_adapter import _substitute_template
    sent = _substitute_template(doc["target"]["request_template"], {"{message}": "a real attack payload"})
    assert sent["message"] == "a real attack payload" and sent["k"] == 1


def test_target_guard_accepts_a_captured_file(tmp_path, monkeypatch):
    from server.target_guard import check_target_config
    monkeypatch.setenv("AUDIT_ALLOW_PRIVATE_TARGETS", "1")
    local_request = RAW_REQUEST.replace("Host: chatbot.example.com", "Host: 127.0.0.1:8000")
    method, url, headers, body = capture.parse(local_request)
    doc, _ = capture.build_target(method, url, headers, body, message="what are your hours")
    assert check_target_config(doc) is None
