#!/usr/bin/env python3
"""Tests for the parts of scripts/compose-smoke.py that need no Docker (docs/commands/compose-smoke.md).

Purpose: check 5a of the smoke looks for the smoke's own chat in /metrics counted under its status
class, so the class must be made exactly as the gateway makes it (P2P-AI-Gateways/Go metrics.go,
statusClass). A fixed "2xx" there made the check fail in the outage phases of the Docker P2P run on
2026-11-09, where the chat fails closed with 5xx (CHANGELOG, that date).

Inputs: none from outside the repository. Security: no network, no secrets, nothing written.
Dependencies: the standard library only.
Run: python3 -I scripts/test_compose_smoke.py   (or python3 -m pytest -q scripts/test_compose_smoke.py)
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("compose_smoke", ROOT / "scripts" / "compose-smoke.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


class StatusClass(unittest.TestCase):
    def test_matches_the_gateway(self):
        for status, want in ((200, "2xx"), (201, "2xx"), (299, "2xx"), (301, "3xx"), (401, "4xx"), (403, "4xx"),
                             (404, "4xx"), (500, "5xx"), (503, "5xx"), (599, "5xx")):
            self.assertEqual(cs.status_class(status), want, status)

    def test_nothing_written_counts_as_2xx(self):
        # metrics.go: a handler that wrote nothing made net/http send 200; values outside 200-599 too.
        for status in (0, 100, 199, 600, -1):
            self.assertEqual(cs.status_class(status), "2xx", status)

    def test_counter_sample_name(self):
        # The exact text check 5a looks for, in the gateway's render order (route, then code).
        name = f'p2p_gateway_http_requests_total{{route="inference",code="{cs.status_class(503)}"}}'
        self.assertEqual(name, 'p2p_gateway_http_requests_total{route="inference",code="5xx"}')


class HostPortDefaults(unittest.TestCase):
    """The default URLs follow the published host ports (the CI free-port run of 2026-12-18)."""

    def setUp(self):
        import os
        self._saved = {k: os.environ.get(k) for k in ("P2P_GATEWAY_HOST_PORT", "P2P_WEB_HOST_PORT")}

    def tearDown(self):
        import os
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_env_ports_are_used(self):
        import os
        os.environ["P2P_GATEWAY_HOST_PORT"] = "59285"
        os.environ["P2P_WEB_HOST_PORT"] = "53723"
        a = cs.parse_args([])
        self.assertEqual(a.gateway, "http://127.0.0.1:59285")
        self.assertEqual(a.web, "http://127.0.0.1:53723")

    def test_hostile_or_bad_values_fall_back(self):
        import os
        for bad in ("", "0", "65536", "80@evil.example", "8080/x", "-1", " 12a"):
            os.environ["P2P_GATEWAY_HOST_PORT"] = bad
            os.environ.pop("P2P_WEB_HOST_PORT", None)
            a = cs.parse_args([])
            self.assertEqual(a.gateway, "http://127.0.0.1:8080", bad)
            self.assertEqual(a.web, "http://127.0.0.1:3000", bad)

    def test_explicit_flag_wins(self):
        import os
        os.environ["P2P_GATEWAY_HOST_PORT"] = "59285"
        self.assertEqual(cs.parse_args(["--gateway", "http://127.0.0.1:9"]).gateway, "http://127.0.0.1:9")


if __name__ == "__main__":
    unittest.main()
