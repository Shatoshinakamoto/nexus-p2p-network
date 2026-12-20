#!/usr/bin/env python3
"""compose-smoke.py: end-to-end gateway/web smoke for legacy or P2P Compose topologies.

Purpose
    Tests gateway authentication, API inference, web sessions/CSRF, web-to-gateway inference,
    gateway restart persistence and key revocation. With docker-compose.direct.yml it tests the
    legacy direct Ollama compatibility route; with the P2P-only Compose profile and a live node it
    tests web -> gateway -> node -> provider Ollama (the node attaches to the gateway's node port).
    Network isolation must be checked
    separately with scripts/p2p-network-check.py.
    Docs:
    docs/commands/compose-smoke.md.

What it does (in order; every step prints PASS or FAIL)
    1. Gateway and web health endpoints answer 200.
    2. The gateway refuses a request without a key (401) and a wrong admin key (401/403).
    3. The admin key creates a short-lived user key ("compose-smoke"), and the gateway lists
       the model and answers a chat completion with it (gateway -> Ollama). When
       GATEWAY_METRICS_TOKEN is set, /metrics refuses the admin key and, with the metrics
       token, shows that chat counted under its status class (2xx; 5xx when the provider is
       down and --expect-unavailable is given) without exposing the key.
    4. The web container is recreated with that key (`docker compose up -d --wait --no-deps
       web`), the bootstrap admin signs in, and the web lists the model and answers a chat
       through the gateway. Requests without a session (401) or without the CSRF token (403)
       are refused.
    5. The gateway container restarts (`docker compose restart gateway`), and the user key
       still works (GATEWAY_STATE_FILE persistence), through the gateway and through the web.
    6. The user key is revoked and stops working (401). The web session is signed out.

Inputs and trust boundaries
    * Environment: GATEWAY_ADMIN_KEY (required), WEB_ADMIN_EMAIL and WEB_ADMIN_PASSWORD
      (required: the web bootstrap admin), plus the other variables `docker compose` needs
      for interpolation. All are secrets or account data and are never printed.
    * Network: HTTP to the gateway and web URLs (default the loopback ports the compose file
      publishes). Responses are untrusted: they are parsed as JSON with size limits, and only
      status codes and short error codes are printed (no bodies, which can hold keys).
    * Subprocess: `docker compose ...` with a fixed argument list (no shell, CWE-78).

Side effects
    Recreates the web container and restarts the gateway container of the compose project
    in the current directory. Run it against a development stack only.

Security controls
    * CWE-532 / NIST AU-9: secrets never reach stdout or stderr; failure details are
      reduced to status codes and error codes.
    * CWE-78: subprocess calls use argument lists, never a shell.
    * CWE-400: every HTTP read is capped (1 MiB) and every request and wait has a deadline.
    * The created user key has a small token cap and is revoked at the end, even on failure.

Dependencies
    Python 3.9+ standard library only (no third-party packages to audit), and the docker
    CLI with Compose v2 for steps 4 and 5.

Exit codes
    0 every check passed, 1 at least one check failed, 2 usage or environment error.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

# Container engine: docker or podman, from P2P_CONTAINER_ENGINE (docs/features/container-engines.md).
# SECURITY: container_engine.choose() returns one of two fixed command names, never text from the environment
# (CWE-78, CWE-88).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import container_engine  # noqa: E402


def ctr() -> str:
    """The container engine command to run ("docker" or "podman"); Docker when neither is installed."""
    return container_engine.choose(fallback="docker")


MAX_BODY = 1 << 20  # SECURITY: cap every response read (CWE-400)
CHAT_PROMPT = "Reply with one short word."


class Http:
    """Minimal JSON-over-HTTP client with manual cookie handling.

    Cookies are kept by hand because the web app marks them `Secure` in production mode and
    Python's cookie jar will not send `Secure` cookies over http://127.0.0.1, while browsers
    treat loopback as a secure context. Only the two web session cookies are stored.
    """

    def __init__(self, base: str, timeout: float) -> None:
        """base: scheme://host:port without a trailing slash. timeout: seconds per request."""
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.cookies: dict[str, str] = {}

    def get_text(self, path: str, bearer: str | None = None) -> tuple[int, str]:
        """GET a text resource (capped at MAX_BODY): (status, text). Status -1 on a transport error."""
        h = {"Authorization": "Bearer " + bearer} if bearer else {}
        req = urllib.request.Request(self.base + path, method="GET", headers=h)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (fixed http base URL)
                return r.status, r.read(MAX_BODY).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, ""
        except (urllib.error.URLError, OSError, TimeoutError):
            return -1, ""

    def call(self, method: str, path: str, *, bearer: str | None = None, body: Any = None,
             headers: dict[str, str] | None = None, use_cookies: bool = False) -> tuple[int, Any]:
        """Send one request and return (status, parsed JSON or None).

        A transport error (connection refused, timeout) returns status -1, so callers can poll
        and report without raising. The body is never returned unparsed, so error paths cannot
        echo it.
        """
        h = {"Accept": "application/json"}
        if body is not None:
            h["Content-Type"] = "application/json"
        if bearer:
            h["Authorization"] = "Bearer " + bearer
        if use_cookies and self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if headers:
            h.update(headers)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, method=method, headers=h, data=data)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (fixed http base URL)
                status, raw, set_cookies = r.status, r.read(MAX_BODY + 1), r.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            status, raw, set_cookies = e.code, e.read(MAX_BODY + 1), e.headers.get_all("Set-Cookie") or []
        except (urllib.error.URLError, OSError, TimeoutError):
            return -1, None
        for c in set_cookies:
            name, _, rest = c.partition("=")
            value = rest.split(";", 1)[0]
            if name in ("p2p_session", "p2p_csrf"):
                if value:
                    self.cookies[name] = value
                else:
                    self.cookies.pop(name, None)
        if len(raw) > MAX_BODY:
            return status, None
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


class _Abort(Exception):
    """Raised when a failed check makes the remaining checks meaningless."""


class Report:
    """Collects check results and prints one line per check (never secrets)."""

    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, ok: bool, detail: Any = "") -> bool:
        """Record a check. detail must be safe to print: a status code or an error code."""
        if ok:
            self.passed += 1
            print(f"PASS {name}", flush=True)
        else:
            self.failed += 1
            print(f"FAIL {name}" + (f" :: {str(detail)[:120]}" if detail != "" else ""), flush=True)
        return ok


def err_code(body: Any) -> str:
    """Return only the machine-readable error code of an error body (safe to print)."""
    if isinstance(body, dict):
        e = body.get("error")
        if isinstance(e, dict):
            return str(e.get("code") or e.get("type") or "")[:40]
        if isinstance(body.get("code"), str):
            return body["code"][:40]
    return ""


def wait_for(fn, seconds: float, interval: float = 2.0):
    """Call fn() until it returns a truthy value or the deadline passes; return the last value."""
    deadline = time.monotonic() + seconds
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(interval)
        value = fn()
    return value


def compose(args: list[str], compose_file: str | None, compose_env_file: str | None, extra_env: dict[str, str] | None, timeout: float) -> int:
    """Run `docker compose [-f FILE] ARGS...` without a shell and return its exit code.

    SECURITY: argument list, no shell (CWE-78). extra_env adds variables for compose
    interpolation; output goes to this process's stdout, and compose does not print
    environment values.
    """
    cmd = ([ctr(), "compose"] +
           (["-f", compose_file] if compose_file else []) +
           (["--env-file", compose_env_file] if compose_env_file else []) + args)
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    try:
        return subprocess.run(cmd, env=env, timeout=timeout, check=False).returncode  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"docker compose {' '.join(args)}: {type(e).__name__}", file=sys.stderr)
        return 1


def gateway_chat(gw: Http, key: str, model: str) -> tuple[int, str]:
    """One non-streaming OpenAI-style chat completion through the selected gateway route: (status, text)."""
    s, b = gw.call("POST", "/v1/chat/completions", bearer=key, body={
        "model": model, "stream": False, "max_tokens": 16,
        "messages": [{"role": "user", "content": CHAT_PROMPT}]})
    text = ""
    if s == 200 and isinstance(b, dict):
        try:
            text = str(b["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError):
            text = ""
    return s, text


def web_chat(web: Http, model: str, csrf: str | None) -> tuple[int, str, Any]:
    """One non-streaming chat through the web app's Ollama-compatible /api/chat; the selected Compose topology determines whether gateway routing is legacy-direct or P2P-node-backed."""
    headers = {"X-CSRF-Token": csrf} if csrf else {}
    s, b = web.call("POST", "/api/chat", use_cookies=True, headers=headers, body={
        "model": model, "stream": False, "options": {"num_predict": 16},
        "messages": [{"role": "user", "content": CHAT_PROMPT}]})
    text = ""
    if s == 200 and isinstance(b, dict) and isinstance(b.get("message"), dict):
        text = str(b["message"].get("content") or "")
    return s, text, b


def _host_port(var: str, default: int) -> int:
    """Return the published host port named by environment variable `var`, or `default`.

    SECURITY: allow-list validation (digits only, 1-65535); anything else falls back to the default
    rather than being placed in a URL (CWE-20).
    """
    raw = (os.environ.get(var) or "").strip()
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return default


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Command-line options; see docs/commands/compose-smoke.md."""
    p = argparse.ArgumentParser(description="End-to-end gateway and web smoke for the selected Compose topology.")
    # The defaults follow the host ports Compose publishes (P2P_GATEWAY_HOST_PORT / P2P_WEB_HOST_PORT, the same
    # variables docker-compose.yml reads), so a CI run on free ports reaches the stack it started (the smoke
    # probed 8080/3000 while the stack listened elsewhere, 2026-12-18). Only a port number is taken from the
    # environment; the host stays 127.0.0.1 (SECURITY: no env-controlled host, CWE-918).
    gw_port = _host_port("P2P_GATEWAY_HOST_PORT", 8080)
    web_port = _host_port("P2P_WEB_HOST_PORT", 3000)
    p.add_argument("--gateway", default=f"http://127.0.0.1:{gw_port}", help="gateway base URL (default: %(default)s)")
    p.add_argument("--web", default=f"http://127.0.0.1:{web_port}", help="web base URL (default: %(default)s)")
    p.add_argument("--model", default=os.environ.get("OLLAMA_MODEL") or "llama3.2:1b",
                   help="model that Ollama has pulled (default: $OLLAMA_MODEL or %(default)s)")
    p.add_argument("--compose-file", default=None, help="compose file passed to docker compose -f (default: Compose's own lookup)")
    p.add_argument("--compose-env-file", default=None, help="private env file passed to docker compose --env-file")
    p.add_argument("--expect-unavailable", action="store_true",
                   help="negative P2P test: require gateway and web inference to fail with HTTP 5xx")
    p.add_argument("--timeout", type=float, default=180.0,
                   help="seconds to wait for each readiness condition and per HTTP request (default: %(default)s)")
    a = p.parse_args(argv)
    for name in ("gateway", "web"):
        url = getattr(a, name)
        # SECURITY: only http(s) URLs (no file:, ftp: or other urllib schemes, CWE-918).
        if not url.startswith(("http://", "https://")):
            p.error(f"--{name} must be an http:// or https:// URL")
    if not (1 <= a.timeout <= 3600):
        p.error("--timeout must be between 1 and 3600 seconds")
    if not a.model or len(a.model) > 120:
        p.error("--model must be 1-120 characters")
    return a


def status_class(status: int) -> str:
    """The gateway's status-class label for a response status, as metrics.go statusClass makes it:
    "2xx" to "5xx". A status outside 200-599 counts as "2xx" (a handler that wrote nothing made
    net/http send 200). The /metrics check uses it to look for the smoke's own chat."""
    if status < 200 or status > 599:
        return "2xx"
    return f"{status // 100}xx"


def main(argv: list[str]) -> int:
    """Run every check; return 0 when all pass, 1 when any fails, 2 on a usage error."""
    a = parse_args(argv)
    admin = os.environ.get("GATEWAY_ADMIN_KEY", "")
    email = os.environ.get("WEB_ADMIN_EMAIL", "")
    password = os.environ.get("WEB_ADMIN_PASSWORD", "")
    metrics_token = os.environ.get("GATEWAY_METRICS_TOKEN", "")  # optional: enables the /metrics checks
    if not admin or not email or not password:
        print("GATEWAY_ADMIN_KEY, WEB_ADMIN_EMAIL and WEB_ADMIN_PASSWORD must be set", file=sys.stderr)
        return 2

    gw, web, r = Http(a.gateway, a.timeout), Http(a.web, a.timeout), Report()
    key, key_id = "", ""
    try:
        # 1. Health.
        r.check("gateway /health", wait_for(lambda: gw.call("GET", "/health")[0] == 200, a.timeout))
        r.check("web /api/health", wait_for(lambda: web.call("GET", "/api/health")[0] == 200, a.timeout))

        # 2. Gateway authentication.
        s, _ = gw.call("POST", "/v1/chat/completions", body={"model": a.model, "messages": [{"role": "user", "content": "x"}]})
        r.check("gateway refuses a request without a key (401)", s == 401, s)
        s, _ = gw.call("GET", "/v1/admin/keys", bearer="p2p-wrong-" + "0" * 32)
        r.check("gateway refuses a wrong admin key", s in (401, 403), s)

        # 3. User key, model list and chat through the gateway.
        s, b = gw.call("POST", "/v1/admin/keys", bearer=admin, body={"name": "compose-smoke", "monthly_token_cap": 200000})
        if isinstance(b, dict):
            key, key_id = str(b.get("key") or ""), str(b.get("id") or "")
        if not r.check("admin creates a user key", s == 201 and key.startswith("p2p-") and key_id != "", s):
            raise _Abort()  # every later check needs the key

        def model_listed() -> bool:
            st, body = gw.call("GET", "/v1/models", bearer=key)
            return st == 200 and isinstance(body, dict) and any(m.get("id") == a.model for m in body.get("data") or [] if isinstance(m, dict))
        # During an outage, cached model metadata is not proof of readiness; test inference itself.
        if not a.expect_unavailable:
            r.check(f"gateway lists {a.model}", wait_for(model_listed, a.timeout), "model not listed; was it pulled?")
        s, text = gateway_chat(gw, key, a.model)
        if a.expect_unavailable:
            r.check("gateway inference fails closed during P2P provider outage (5xx)", 500 <= s < 600, s)
        else:
            r.check("chat through the gateway (gateway -> selected route)", s == 200 and text.strip() != "", s)

        # Metrics (only when the stack was started with GATEWAY_METRICS_TOKEN). The gateway counts
        # the chat just made under its status class: 2xx normally, 5xx when the provider is down
        # and it fails closed (--expect-unavailable). Its counters live in memory and a gateway
        # restart clears them, so the check relies on this run's own chat, never on an earlier run's.
        if metrics_token:
            counted = f'p2p_gateway_http_requests_total{{route="inference",code="{status_class(s)}"}}'
            s_m, _ = gw.get_text("/metrics", bearer=admin)
            r.check("gateway /metrics refuses the admin key (401)", s_m == 401, s_m)
            s_m, body = gw.get_text("/metrics", bearer=metrics_token)
            # SECURITY: the body must hold neither the user key nor its id (CWE-532); the detail
            # printed on failure holds only statuses and the fixed sample name, never the body.
            r.check("gateway /metrics with the metrics token counts the chat",
                    s_m == 200 and counted in body and key not in body and key_id not in body,
                    f"{s_m}, expected {counted}")

        # 4. Web app in gateway mode with the new key.
        rc = compose(["up", "-d", "--wait", "--no-deps", "web"], a.compose_file, a.compose_env_file,
                     {"WEB_GATEWAY_API_KEY": key}, a.timeout + 120)
        r.check("web recreated with the gateway key", rc == 0, f"exit {rc}")
        r.check("web /api/health after recreate", wait_for(lambda: web.call("GET", "/api/health")[0] == 200, a.timeout))
        s, b = web.call("POST", "/api/auth/login", body={"email": email, "password": password})
        csrf = str(b.get("csrf") or "") if isinstance(b, dict) else ""
        r.check("bootstrap admin signs in to the web", s == 200 and "p2p_session" in web.cookies and csrf != "", s)
        s, _ = Http(a.web, a.timeout).call("GET", "/api/models")
        r.check("web refuses /api/models without a session (401)", s == 401, s)
        s, b = web.call("GET", "/api/models", use_cookies=True)
        models = b.get("models") if isinstance(b, dict) else None
        if not a.expect_unavailable:
            r.check("web lists the model through the gateway",
                    s == 200 and isinstance(b, dict) and b.get("source") == "gateway" and isinstance(models, list)
                    and any(isinstance(m, dict) and m.get("tag") == a.model for m in models), (s, err_code(b)))
        else:
            r.check("web model endpoint remains gateway-backed during outage",
                    s == 200 and isinstance(b, dict) and b.get("source") == "gateway", (s, err_code(b)))
        s, _, b = web_chat(web, a.model, None)
        r.check("web refuses a chat without the CSRF token (403)", s == 403, (s, err_code(b)))
        s, text, b = web_chat(web, a.model, csrf)
        if a.expect_unavailable:
            r.check("web inference fails closed during P2P provider outage (5xx)", 500 <= s < 600, (s, err_code(b)))
        else:
            r.check("chat through the web (web -> gateway -> selected route)", s == 200 and text.strip() != "", (s, err_code(b)))

        # 5. Gateway restart: the key must survive (GATEWAY_STATE_FILE on the gateway_data volume).
        rc = compose(["restart", "gateway"], a.compose_file, a.compose_env_file, None, a.timeout + 60)
        r.check("gateway restarted", rc == 0, f"exit {rc}")
        r.check("gateway /health after restart", wait_for(lambda: gw.call("GET", "/health")[0] == 200, a.timeout))
        s, _ = gw.call("GET", "/v1/usage", bearer=key)
        r.check("user key still valid after the gateway restart", s == 200, s)
        if not a.expect_unavailable:
            r.check(f"gateway lists {a.model} after restart", wait_for(model_listed, a.timeout))
        s, text, b = web_chat(web, a.model, csrf)
        if a.expect_unavailable:
            r.check("web inference still fails closed after gateway restart (5xx)", 500 <= s < 600, (s, err_code(b)))
        else:
            r.check("chat through the web after the gateway restart", s == 200 and text.strip() != "", (s, err_code(b)))
    except _Abort:
        pass
    finally:
        # 6. Clean up even when a check failed: revoke the key and sign out.
        if key_id:
            s, _ = gw.call("DELETE", "/v1/admin/keys/" + key_id, bearer=admin)
            r.check("admin revokes the user key", s == 200, s)
            s, _ = gw.call("GET", "/v1/usage", bearer=key)
            r.check("revoked key refused (401)", s == 401, s)
        if web.cookies:
            web.call("POST", "/api/auth/logout", use_cookies=True, headers={"X-CSRF-Token": web.cookies.get("p2p_csrf", "")})

    print(f"{r.passed}/{r.passed + r.failed} checks passed", flush=True)
    return 0 if r.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
