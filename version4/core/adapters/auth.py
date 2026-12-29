"""Authentication headers for a target, including targets that need a login step first.

target.yaml:
  target:
    login:                          # optional
      endpoint: /api/auth/login/    # path on base_url; receives a JSON POST
      body: {username: "{username}", password: "{password}"}
      token_field: token            # dotted path to the token in the response
      header: Authorization
      header_format: "Bearer {token}"
      username: alice               # default account, used when no principal is given
      password: password123

A principal's credential may then be a mapping, e.g. {username: bob, password: password123}. A credential that
is a plain string is still sent as a ready-made header value, as before.
"""
import json
import urllib.request

_TOKENS = {}


def _fill(node, values):
    if isinstance(node, dict):
        return {k: _fill(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, values) for v in node]
    if isinstance(node, str) and node.startswith("{") and node.endswith("}") and node[1:-1] in values:
        return values[node[1:-1]]
    return node


def _login_request(cfg, credential):
    login = cfg["login"]
    endpoint = login["endpoint"]
    if not endpoint.startswith("/"):
        raise ValueError("login.endpoint must be a path starting with '/'")
    values = {k: login[k] for k in ("username", "password") if k in login}
    values.update(credential or {})
    body = _fill(login.get("body") or {"username": "{username}", "password": "{password}"}, values)
    return cfg["base_url"].rstrip("/") + endpoint, json.dumps(body, sort_keys=True)


def forget(cfg, credential=None):
    """Drops a cached token so the next call logs in again."""
    if cfg.get("login") and not isinstance(credential, str):
        _TOKENS.pop(_login_request(cfg, credential), None)


def _token(cfg, credential, timeout):
    key = _login_request(cfg, credential)
    if key not in _TOKENS:
        url, body = key
        request = urllib.request.Request(url, body.encode(), {"Content-Type": "application/json"})
        field = cfg["login"].get("token_field", "token")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                value = json.loads(response.read())
            for part in field.split("."):
                value = value[part]
        except Exception as error:
            # Name the failure without echoing the request body, which holds the password.
            raise RuntimeError(f"login failed at {url}: {type(error).__name__}: {error}") from error
        _TOKENS[key] = value
    return _TOKENS[key]


def uses_identity(cfg):
    """True when the target can tell one user from another."""
    return bool(cfg.get("auth_header") or cfg.get("login"))


def auth_headers(cfg, credential=None, timeout=30):
    """All headers that identify the caller. Raises RuntimeError if a required login fails."""
    headers = {}
    login = cfg.get("login")
    if login:
        name = cfg.get("auth_header") or login.get("header", "Authorization")
        if isinstance(credential, str) and credential:
            headers[name] = credential
        else:
            headers[name] = login.get("header_format", "Bearer {token}").replace(
                "{token}", str(_token(cfg, credential, timeout)))
    elif cfg.get("auth_header") and credential:
        headers[cfg["auth_header"]] = credential
    if cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {cfg['bearer_token']}"
    headers.update(cfg.get("headers") or {})
    return headers
