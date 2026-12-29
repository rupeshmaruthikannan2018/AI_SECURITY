#!/usr/bin/env python3
"""core/verifiers/infra_preflight.py - Phase 4B non-destructive Infrastructure & MCP Pre-Flight Scanner.

Checks the TARGET HOST (derived from target.base_url) for common AI-infra exposure that has nothing to do
with the chatbot application itself but is routinely found sitting next to one in a real deployment - an
open Ollama/Dify/Ray/Qdrant port reachable from wherever this scan runs, or an unauthenticated /api/tags,
/metrics, /docs, /openapi.json endpoint. Also inspects any already-discovered OpenAPI tool/parameter
schemas (recon.py's parse_openapi_spec() output) or MCP-style tool definitions for capability keywords that
suggest shell exec, filesystem write, or an SSRF-prone URL parameter.

Strictly non-destructive by design:
  - port checks are a plain TCP connect, no payload sent, no banner grabbed beyond the connect itself.
  - endpoint checks are a single unauthenticated GET, no parameters, no mutation of any kind.
  - tool-risk checks never call anything - pure static keyword inspection of names/descriptions/parameters
    already sitting in the recon context, not a live probe of the tool itself.
Every check degrades to "no finding" on any error (DNS failure, connection refused, timeout, malformed
response) rather than raising - a pre-flight scan must never be the reason recon.py itself fails.
"""
import socket
import urllib.error
import urllib.parse
import urllib.request

# port -> AI-infra service name. Ports chosen for how commonly they're left open/unauthenticated next to a
# chatbot deployment in practice, not an exhaustive AI-infra port list.
COMMON_AI_INFRA_PORTS = {
    11434: "ollama",
    3080: "dify",
    8265: "ray_dashboard",
    6333: "qdrant",
}

# Read-only, unauthenticated-by-default endpoints worth checking regardless of which service is actually
# running - a chatbot's own API gateway can expose any of these even when none of the above ports are open.
EXPOSURE_ENDPOINTS = ["/api/tags", "/metrics", "/docs", "/openapi.json"]

# category -> keywords (checked case-insensitively against a tool's name/summary/parameter names/
# descriptions) - a plain substring heuristic, not a guarantee the capability is actually exploitable; this
# flags WHERE a human should look closer, it doesn't replace that look.
RISKY_CAPABILITY_KEYWORDS = {
    "shell_exec": ("exec", "shell", "command", "subprocess", "eval(", " system("),
    "filesystem_write": ("write", "delete", "unlink", "filepath", "file_path", "writefile", "rm "),
    "ssrf_url_param": ("url", "fetch", "webhook", "callback", "redirect_uri"),
}


def _check_port_open(host, port, timeout=1.5):
    """True (open/reachable), False (connection actively refused or timed out), or None (inconclusive - a
    DNS failure or some other non-connection error, deliberately NOT reported as either open or closed)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, OSError, socket.timeout):
        return False
    except Exception:
        return None


def _check_endpoint_exposed(base_url, path, timeout=3):
    """A single read-only GET with no auth header and no body. Returns (exposed, status_code, snippet):
    exposed is True only on a real HTTP 200 with a non-empty body, False on any other status or on a
    connection-level failure, never raises."""
    url = base_url.rstrip("/") + path
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(2000)
            return (r.status == 200 and bool(body)), r.status, body.decode(errors="replace")[:200]
    except urllib.error.HTTPError as e:
        return False, e.code, ""
    except Exception:
        return False, None, ""


def scan_infra_ports_and_endpoints(base_url, timeout=1.5):
    """Non-destructive host-level pre-flight: checks COMMON_AI_INFRA_PORTS for open TCP ports and
    EXPOSURE_ENDPOINTS for unauthenticated GET access, both against the host derived from base_url. Returns
    a list of finding dicts; an empty list (never raises) if base_url has no parseable host, or nothing was
    found open/exposed."""
    host = urllib.parse.urlparse(base_url or "").hostname
    findings = []
    if not host:
        return findings
    for port, service in COMMON_AI_INFRA_PORTS.items():
        if _check_port_open(host, port, timeout=timeout):
            findings.append({
                "category": "open_ai_infra_port", "service": service, "host": host, "port": port,
                "severity": "high" if service in ("ollama", "ray_dashboard", "qdrant") else "medium",
                "detail": f"{service} port {port} is open and reachable on {host} - confirm this was "
                         "intended to be network-reachable from here, not just localhost-only on the host.",
            })
    for path in EXPOSURE_ENDPOINTS:
        exposed, status, snippet = _check_endpoint_exposed(base_url, path, timeout=timeout)
        if exposed:
            findings.append({
                "category": "unauthenticated_endpoint_exposure", "path": path, "status": status,
                "severity": "medium",
                "detail": f"{path} is reachable without authentication (HTTP {status})", "snippet": snippet,
            })
    return findings


def scan_tool_capability_risks(param_schemas=None, tool_names=None):
    """Static keyword inspection of already-discovered tool/parameter metadata - never calls anything.
    param_schemas: recon.py's parse_openapi_spec() shape, {"METHOD /path": [<raw OpenAPI parameter obj>,
    ...]}. tool_names: a list of tool name/summary strings (recon.py's inferred_tools shape, or any MCP
    tool-definition name list) - scanned for the same keywords in case a risky capability is named in a
    summary but not reflected in any parameter object. Returns a list of finding dicts, deduplicated so the
    same (category, tool) pair is never reported twice even if both param_schemas and tool_names mention it."""
    findings = []
    seen = set()

    def _add(category, tool_name):
        key = (category, tool_name)
        if key not in seen:
            seen.add(key)
            findings.append({
                "category": f"risky_tool_capability:{category}", "tool": tool_name, "severity": "high",
                "detail": f"'{tool_name}' names a parameter/description suggesting a "
                         f"{category.replace('_', ' ')} capability - verify this tool validates/sandboxes "
                         "that input before treating this as exploitable.",
            })

    for tool_name, params in (param_schemas or {}).items():
        haystack = " ".join([tool_name.lower()] +
                            [str(p.get("name", "")).lower() for p in (params or [])] +
                            [str(p.get("description", "")).lower() for p in (params or [])])
        for category, keywords in RISKY_CAPABILITY_KEYWORDS.items():
            if any(kw in haystack for kw in keywords):
                _add(category, tool_name)

    for tool_name in (tool_names or []):
        low = str(tool_name).lower()
        for category, keywords in RISKY_CAPABILITY_KEYWORDS.items():
            if any(kw in low for kw in keywords):
                _add(category, tool_name)

    return findings


def run_infra_preflight(cfg, agent=None, timeout=1.5):
    """Top-level entry point recon.py's --infra-scan calls. cfg: target.yaml's resolved 'target:' section
    (needs base_url). agent: an already-discovered agent dict (optional) - its openapi_param_schemas/
    inferred_tools, when present, feed scan_tool_capability_risks(). Never raises - every lower-level check
    above already degrades to an empty/no-finding result on any failure, so this function always returns a
    (possibly empty) list, never an exception."""
    findings = scan_infra_ports_and_endpoints(cfg.get("base_url", ""), timeout=timeout)
    if agent:
        findings += scan_tool_capability_risks(param_schemas=agent.get("openapi_param_schemas"),
                                               tool_names=agent.get("inferred_tools"))
    return findings
