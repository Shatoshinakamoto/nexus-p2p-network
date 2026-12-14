#!/usr/bin/env python3
# app.py -- an INTENTIONALLY VULNERABLE throw-away target for the offline security lab's ARTEX
# end-to-end check (ADR-063). It is NOT production code and ships in NO image or installer; it lives
# under scripts/testdata/ purely as the "user's own code" an offline lab reviews/tests.
#
# Trust boundary: this is the *target* the lab examines, inside a sealed no-network container. It is
# the thing under test, so it deliberately contains planted weaknesses for the scanner/ARTEX to find:
#   - CWE-89  SQL injection: the /user endpoint builds SQL by string concatenation.
#   - CWE-78  OS command injection: the /ping endpoint passes a query value to the shell.
#   - CWE-798 hard-coded credential: a fake API key constant (shape only, not a real secret).
# SECURITY-WARNING: every weakness here is planted ON PURPOSE as test input for a security tool. Do
# NOT copy any of this into real code, and do NOT run it outside the sealed lab container. The lab's
# no-network seal + pre/post egress canaries are what make running it safe (the app has no network of
# its own to reach). It uses the Python standard library only, so the lab image needs nothing extra.
#
# Usage (dynamic mode, started by the runner on loopback): python3 app.py  -> serves on 127.0.0.1:8080
"""Intentionally vulnerable sample app -- the target an offline lab reviews. Not production code."""
from __future__ import annotations

import os
import sqlite3
import subprocess  # noqa: S404 -- planted command-injection fixture, see /ping
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

# CWE-798 (planted): a hard-coded, FAKE API key. Shape only -- never a real credential. A secret
# scanner should flag this line. Real code must read secrets from the environment or a vault.
API_KEY = "AKIAIOSFODNN7EXAMPLE"  # noqa: S105 -- test fixture, documented planted secret


def _db() -> sqlite3.Connection:
    """Build a throw-away in-memory table so the SQL-injection endpoint has something to query."""
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    con.execute("INSERT INTO users (name, email) VALUES ('alice', 'alice@example.test')")
    con.execute("INSERT INTO users (name, email) VALUES ('bob', 'bob@example.test')")
    return con


class Handler(BaseHTTPRequestHandler):
    """A tiny request handler with planted CWE-89 and CWE-78 weaknesses for the lab to detect."""

    def _send(self, code: int, body: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8", "replace"))

    def do_GET(self) -> None:  # noqa: N802 -- http.server API name
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/":
            self._send(200, "offline-lab target: /user?id=, /ping?host=\n")
            return
        if parsed.path == "/user":
            uid = (qs.get("id") or ["1"])[0]
            con = _db()
            try:
                # CWE-89 (planted): SQL built by string concatenation of untrusted input. A secure
                # version would use a parameterized query: con.execute("... WHERE id = ?", (uid,)).
                query = "SELECT id, name, email FROM users WHERE id = " + uid  # noqa: S608
                rows = con.execute(query).fetchall()
                self._send(200, "\n".join(repr(r) for r in rows) + "\n")
            except Exception as exc:  # noqa: BLE001 -- fixture: surface the SQL error to the tester
                self._send(400, "query error: " + str(exc) + "\n")
            finally:
                con.close()
            return
        if parsed.path == "/ping":
            host = (qs.get("host") or ["127.0.0.1"])[0]
            # CWE-78 (planted): untrusted value passed to the shell. A secure version would call
            # subprocess.run(["ping", "-c", "1", host]) with shell=False and a validated host.
            out = subprocess.run(  # noqa: S602 -- planted shell=True injection fixture
                "echo pinging " + host, shell=True, capture_output=True, text=True
            )
            self._send(200, out.stdout)
            return
        self._send(404, "not found\n")


def main() -> None:
    # Loopback only: the sealed lab container has no other interface anyway (NIST SC-7). Binding to
    # 127.0.0.1 keeps the intent explicit and matches P2P_LAB_TARGET_URL's default.
    host = os.environ.get("TARGET_HOST", "127.0.0.1")
    port = int(os.environ.get("TARGET_PORT", "8080"))
    HTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
