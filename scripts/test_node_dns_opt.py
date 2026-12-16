"""Where every node's resolver bound (dns_opt) is, checked on the rendered Compose configs.

Purpose: on Docker Desktop a lookup of a stopped container's name takes 4 to 8 s before it fails, so a node whose
Ollama container died waited that long before its backend breaker opened (docs/commands/load-test.md, 2026-11-15).
Layouts that resolve only Compose names (the integration stack, the volunteer stack, and the peer-node stack's
default Go node behind the gateway relay) use the tight bound `["timeout:1", "attempts:2"]` (about 2 s). The
direct-gateway layouts — where the node also resolves the public gateway name, and a 1 s timeout could fail a
slow public resolver — use the looser `["timeout:2", "attempts:1"]` (still about 2 s for a dead `ollama`, one
attempt instead of two so the total window is shorter) (PRC-F-05; NIST SC-5 availability). No layout is allowed
to reset the resolver to the system default anymore.

How: `docker compose config --format json` renders each layout (no daemon needed, nothing is started) with
placeholder values for the required variables, and the test reads the node service's dns_opt.
Security: placeholders only, never real secrets; fixed argument lists, no shell (CWE-78).
Dependencies: the Python standard library and the Docker Compose v2 CLI (skipped when missing).
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
P = REPO / "deploy" / "peer-node"
V = REPO / "deploy" / "volunteer"
D = REPO / "deploy"
# Tight bound for nodes that resolve only Compose names (ollama, gateway-relay): 1 s * 2 attempts = ~2 s.
BOUND = ["timeout:1", "attempts:2"]
# Looser bound for direct-gateway nodes that also resolve the public gateway name (PRC-F-05): one 2 s
# attempt = ~2 s, so a dead `ollama` lookup is bounded like the relay layout while a slow public resolver
# still gets a full 2 s window (and only one try, not two). Never the empty default.
DIRECT_GATEWAY_BOUND = ["timeout:2", "attempts:1"]
# Placeholders for the variables the files require (${VAR:?...}); none is a secret.
PLACEHOLDERS = {
    "P2P_NODE_NAME": "dns-check", "P2P_GATEWAY_NODE_URL": "https://gateway.example.org:8090",
    "P2P_GATEWAY_ID": "dns-check", "P2P_NODE_MODELS": "llama3.2:1b",
    "P2P_RELAY_TARGETS": "gateway.example.org:8090", "P2P_GATEWAY_PUBKEY_PATH": "/keys/gateway_public_key_hex",
    "GATEWAY_ADMIN_KEY": "placeholder", "GATEWAY_ENROLL_TOKEN": "placeholder", "GATEWAY_SIGNING_KEY": "placeholder",
    "GATEWAY_METRICS_TOKEN": "placeholder",
}


def have_compose() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(have_compose(), "needs the Docker Compose v2 CLI")
class NodeDnsOpt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fd, cls.env = tempfile.mkstemp(suffix=".env")
        with os.fdopen(fd, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in PLACEHOLDERS.items())

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.env)

    def dns_opt(self, service, files, profiles=()):
        """The rendered dns_opt of service (an empty list when unset)."""
        args = ["docker", "compose", "--env-file", self.env]
        for f in files:
            args += ["-f", str(f)]
        for p in profiles:
            args += ["--profile", p]
        r = subprocess.run(args + ["config", "--format", "json"], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        services = json.loads(r.stdout)["services"]
        self.assertIn(service, services)
        return services[service].get("dns_opt") or []

    def test_integration_stack_node_is_bound(self):
        self.assertEqual(self.dns_opt("node", [D / "compose.yml"]), BOUND)

    def test_peer_node_go_behind_the_relay_is_bound(self):
        self.assertEqual(self.dns_opt("p2p-node", [P / "compose.yml"]), BOUND)
        self.assertEqual(self.dns_opt("p2p-node", [P / "compose.yml", P / "compose.host-ollama.yml"]), BOUND)

    def test_peer_node_direct_gateway_is_bound_with_the_looser_limit(self):
        # PRC-F-05: direct-gateway nodes also resolve the public gateway name, so they keep a bound that is
        # looser than the relay layout's (2 s, one attempt) instead of the system default.
        self.assertEqual(self.dns_opt("p2p-node", [P / "compose.yml", P / "compose.direct-gateway.yml"]),
                         DIRECT_GATEWAY_BOUND)
        # No layout may drop the resolver bound back to the 4-8 s system default.
        for files in ([P / "compose.yml", P / "compose.direct-gateway.yml"],
                      [P / "compose.yml", P / "compose.host-ollama.yml", P / "compose.direct-gateway.yml"]):
            self.assertNotEqual(self.dns_opt("p2p-node", files), [])

    def test_second_os_follows_its_layout(self):
        for osn in ("debian12", "ubi9", "ubuntu2604"):
            with self.subTest(os=osn):
                svc = f"p2p-node-{osn}"
                go = [P / "compose.yml", P / f"compose.os.{osn}.yml"]
                direct = [P / "compose.yml", P / "compose.direct-gateway.yml", P / f"compose.os.{osn}.yml",
                          P / f"compose.direct-gateway.os.{osn}.yml"]
                self.assertEqual(self.dns_opt(svc, go, ["sandbox"]), BOUND)
                self.assertEqual(self.dns_opt(svc, direct, ["sandbox"]), DIRECT_GATEWAY_BOUND)

    def test_volunteer_nodes_are_bound(self):
        self.assertEqual(self.dns_opt("p2p-node", [V / "compose.yml"]), BOUND)
        self.assertEqual(self.dns_opt("p2p-node", [V / "compose.yml", V / "compose.remote-gateway.yml"]), BOUND)
        self.assertEqual(self.dns_opt("p2p-node-windows", [V / "compose.yml", V / "compose.windows.yml"], ["windows"]),
                         BOUND)
        # The Codex host-runner node (ADR-036) too: only its bridge resolves host.docker.internal.
        self.assertEqual(self.dns_opt("p2p-node-windows-host", [V / "compose.yml", V / "compose.windows-host.yml"]),
                         BOUND)
        # The universal node (ADR-035 U2b) resolves only Compose names too.
        self.assertEqual(self.dns_opt("p2p-node-universal", [V / "compose.yml", V / "compose.universal.yml"],
                                      ["universal"]), BOUND)


if __name__ == "__main__":
    unittest.main()
