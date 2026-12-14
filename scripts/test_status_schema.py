#!/usr/bin/env python3
"""Static (source-level) check that the five nodes and the gateway expose the same health/status fields (PRC-E-10).

Purpose: NODE-SPEC section 9 says every node language returns the same `GET /status` keys and `GET /healthz`; the
gateway's `GET /health` is documented in P2P-AI-Gateways/SPEC.md. Nothing compared them across languages, so one node
could drop a key unnoticed.

HONESTY: this is NOT a live test. It starts no node and no gateway. It reads each implementation's source text, finds
the function that builds the status object and the `/healthz` / `/health` handler, and checks that every required key
is named there, and that NODE-SPEC section 9 and the gateway SPEC list the same keys. It catches a deleted or renamed
key; it cannot catch a wrong value or a key built dynamically. A live cross-node run is still a separate item.

Inputs: repository source files only (read-only). Trust boundary: none crossed (no network, no subprocess).
Security: CWE-200 guard: asserts `/status` source never names secret-looking keys (token, secret, private_key).
Standard library only (nothing to CVE-check).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODES = ROOT / "P2P-AI-Nodes"

# NODE-SPEC section 9: keys every language returns.
STATUS_KEYS = ["peer_id", "mode", "registered", "version", "loaded", "hardware", "counters", "active_jobs"]
HARDWARE_KEYS = ["cpu_cores", "ram_gb", "gpus"]
GPU_KEYS = ["vendor", "model", "vram_gb"]
GATEWAY_HEALTH_KEYS = ["status", "nodes_online"]

# language -> (file, regex that finds the start of the status object, healthz handler regex)
NODE_SRC = {
    "go": ("Go/internal/node/node.go", r'"peer_id": n\.Ident\.PeerID, "mode": n\.Cfg\.Mode', r'"/healthz".*"ok": true'),
    "python": ("Python/p2pnode/node.py", r'return \{"peer_id": self\.ident\.peer_id', r'route == "/healthz"'),
    "typescript": ("TypeScript/src/node.ts", r"return \{ peer_id: this\.ident\.peerId", r'route === "/healthz"\) send\(200, \{ ok: true \}'),
    "rust": ("Rust/src/node.rs", r'json!\(\{"peer_id": self\.ident\.peer_id, "mode": self\.cfg\.mode', r'\("GET", "/healthz"\) => \("200 OK", json!\(\{"ok": true\}\)\)'),
    "cpp": ("CPP/src/node.cpp", r'\{\{"peer_id", ident->peer_id\}, \{"mode", cfg\.mode\}', r'Get\("/healthz".*\{\\"ok\\":true\}'),
}
# Where hardware sub-keys are visible per language (the status object only passes the hardware struct through in some).
HARDWARE_SRC = {
    "go": "Go/internal/node/config.go",
    "python": "Python/p2pnode/config.py",
    "typescript": "TypeScript/src/config.ts",
    "rust": "Rust/src/node.rs",
    "cpp": "CPP/src/node.cpp",
}


def read(rel: str, base: Path = NODES) -> str:
    return (base / rel).read_text(encoding="utf-8")


def status_window(text: str, start_re: str, span: int = 1500) -> str:
    """Return the source text from the status-object start to `span` characters later (the object literal)."""
    m = re.search(start_re, text)
    if not m:
        raise AssertionError(f"status object start not found: {start_re}")
    return text[m.start(): m.start() + span]


def has_key(window: str, key: str) -> bool:
    # A key appears quoted ("k" in Go, Python, Rust, C++ pairs) or bare (k: in TypeScript).
    return bool(re.search(r'(?<![A-Za-z0-9_])"?' + re.escape(key) + r'"?\s*[:,]', window))


class NodeStatusKeys(unittest.TestCase):
    def test_each_node_builds_every_required_status_key(self):
        for lang, (rel, start_re, _h) in NODE_SRC.items():
            win = status_window(read(rel), start_re)
            for key in STATUS_KEYS:
                with self.subTest(node=lang, key=key):
                    self.assertTrue(has_key(win, key), f"{lang}: /status source does not name '{key}'")

    def test_each_node_serves_healthz_ok_true(self):
        for lang, (rel, _s, health_re) in NODE_SRC.items():
            with self.subTest(node=lang):
                self.assertRegex(read(rel), health_re, f"{lang}: /healthz handler with ok:true not found")

    def test_each_node_mounts_status_route(self):
        for lang, (rel, _s, _h) in NODE_SRC.items():
            with self.subTest(node=lang):
                self.assertIn("/status", read(rel))

    def test_hardware_subkeys_present_in_each_node(self):
        for lang, rel in HARDWARE_SRC.items():
            text = read(rel)
            for key in HARDWARE_KEYS:
                with self.subTest(node=lang, key=key):
                    self.assertIn(key, text, f"{lang}: hardware key '{key}' not in {rel}")

    def test_gpu_subkeys_reach_status_in_each_node(self):
        # Python and TypeScript pass the probe result through; the others build the objects. Check the probe or builder.
        gpu_src = {
            "go": "Go/internal/node/models.go", "python": "Python/p2pnode/hardware.py",
            "typescript": "TypeScript/src/models.ts",
            "rust": "Rust/src/node.rs", "cpp": "CPP/src/node.cpp",
        }
        for lang, rel in gpu_src.items():
            path = NODES / rel
            self.assertTrue(path.exists(), f"{rel} not found")  # a moved file fails loudly, never skips
            text = path.read_text(encoding="utf-8")
            for key in GPU_KEYS:
                with self.subTest(node=lang, key=key):
                    self.assertIn(key, text)

    def test_status_source_names_no_secret_keys(self):
        # SECURITY: CWE-200. The status object must never carry a key, token or secret (NODE-SPEC section 9).
        bad = re.compile(r'(?i)"?(token|secret|private_key|password|api_key)"?\s*:')
        for lang, (rel, start_re, _h) in NODE_SRC.items():
            with self.subTest(node=lang):
                self.assertIsNone(bad.search(status_window(read(rel), start_re)))


class SpecAgrees(unittest.TestCase):
    def test_node_spec_section_9_lists_all_keys(self):
        spec = read("spec/NODE-SPEC.md")
        i = spec.index("## 9. Local status server")
        sect = spec[i: i + 1500]
        for key in STATUS_KEYS + HARDWARE_KEYS + GPU_KEYS + ["/healthz", "/status"]:
            with self.subTest(key=key):
                self.assertIn(key, sect)


class GatewayHealth(unittest.TestCase):
    def test_go_gateway_health_matches_spec(self):
        src = read("internal/gateway/server.go", ROOT / "P2P-AI-Gateways/Go")
        m = re.search(r'p == "/health":\s*\n\s*n, _ := g\.Reg\.NodeCounts\(\)\s*\n\s*return ok\(w, Map\{([^}]*)\}', src)
        self.assertIsNotNone(m, "gateway /health handler not found")
        for key in GATEWAY_HEALTH_KEYS:
            with self.subTest(key=key):
                self.assertIn(f'"{key}"', m.group(1))
        spec = read("SPEC.md", ROOT / "P2P-AI-Gateways")
        self.assertIn('`{"status":"ok","nodes_online":N}`', spec)

    def test_node_attach_listener_health_exists(self):
        src = read("internal/gateway/node_attach.go", ROOT / "P2P-AI-Gateways/Go")
        self.assertIn('p == "/health"', src)


if __name__ == "__main__":
    unittest.main()
