#!/usr/bin/env python3
"""Tests for the self-training switch of deploy/node-native-entrypoint.sh (docs/commands/node-entrypoint.md).

Purpose: the entrypoint turns P2P_NODE_* variables into the node's config file. Since 2026-11-12 it can write the
`self_training` block (ADR-023, docs/features/network-self-training.md section 2.3f), so a node in a container can opt
in to idle-time evaluation jobs. These tests run the real script and check what it writes and what it refuses.

How: the script is run with its container paths (/tmp/node.json, /tmp/platform.json, /tmp/enroll_token,
/app/probe-platform.sh) mapped to a private temporary folder, the way the 2026-11-07 verification did, and with
P2P_NODE_LANG=python, where the node command is `python -m p2pnode`: a stand-in `python` first on PATH exits 0, so
nothing else runs. Each generated block is also checked by the Python node's own validator
(P2P-AI-Nodes/Python/p2pnode/selftrain.py, standard library only), so the script and the node agree.

Inputs: none from outside the repository. Trust boundary: the variables under test play the operator's input.
Security checks pinned here: the block is off unless P2P_NODE_SELF_TRAINING=1; every value is allow-listed and a bad
one exits 2 before any config is written (CWE-20, CWE-74: no value can add JSON keys); a sub-setting without the switch
is refused (fail closed); only kind "eval" is ever written. Nothing is sent over a network; files live in a 0700
mkdtemp folder that is removed afterwards. Dependencies: the standard library and a POSIX sh (dash or busybox are
used when present, as in the images). Run: python3 -I scripts/test_node_entrypoint.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRYPOINT = ROOT / "deploy" / "node-native-entrypoint.sh"
spec = importlib.util.spec_from_file_location("selftrain", ROOT / "P2P-AI-Nodes" / "Python" / "p2pnode" / "selftrain.py")
selftrain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selftrain)

# The shells the node images use: dash (Debian, Ubuntu, UBI via sh) and busybox (Alpine). Plain sh as a fallback.
SHELLS = [s for s in (shutil.which("dash"), shutil.which("busybox")) if s] or [shutil.which("sh")]
ST_VARS = ("P2P_NODE_SELF_TRAINING_IDLE_AFTER_S", "P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY",
           "P2P_NODE_SELF_TRAINING_WINDOWS", "P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY",
           "P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS")


def run_entrypoint(extra: dict, shell: str = SHELLS[0]) -> tuple[int, str, dict | None]:
    """Run the entrypoint with the base variables plus ``extra``.

    :returns: (exit code, stderr, the written config or None when none was written).
    """
    with tempfile.TemporaryDirectory(prefix="entrypoint-test-") as tmp:
        t = Path(tmp)
        # SECURITY: only path literals are rewritten; the logic under test is the script's own text.
        text = ENTRYPOINT.read_text(encoding="utf-8")
        for old in ("/tmp/node.json", "/tmp/platform.json", "/tmp/enroll_token", "/app/probe-platform.sh"):
            assert old in text, old
            text = text.replace(old, str(t / Path(old).name))
        script = t / "entrypoint.sh"
        script.write_text(text, encoding="utf-8")
        bindir = t / "bin"
        bindir.mkdir()
        fake = bindir / "python"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(stat.S_IRWXU)
        pub = t / "pub"
        pub.write_text("a" * 64 + "\n", encoding="utf-8")
        # The environment is built from scratch, so nothing from the caller's shell reaches the script.
        env = {"PATH": f"{bindir}:/usr/bin:/bin", "P2P_NODE_LANG": "python",
               "P2P_NODE_GATEWAY_URL": "http://gateway:8090", "P2P_NODE_GATEWAY_ID": "p2p-gateway",
               "P2P_NODE_GATEWAY_PUBKEY_FILE": str(pub), "P2P_NODE_ENROLL_TOKEN": "t" * 32,
               "P2P_NODE_OLLAMA_URL": "http://p2p-ollama:11434", "P2P_NODE_MODELS": "llama3.2:1b",
               "P2P_NODE_PLATFORM": "off", "P2P_NODE_GPUS": "none"}
        env.update(extra)
        argv = [shell, "sh", str(script), "run"] if shell.endswith("busybox") else [shell, str(script), "run"]
        r = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        cfg = t / "node.json"
        written = json.loads(cfg.read_text(encoding="utf-8")) if cfg.exists() else None
        return r.returncode, r.stderr, written


def node_accepts(block: dict) -> dict:
    """The Python node's own check of a self_training block (raises ValueError when refused)."""
    return selftrain.validate(selftrain.merge(block))


class SelfTrainingSwitch(unittest.TestCase):
    def test_off_by_default_writes_no_block(self):
        for extra in ({}, {"P2P_NODE_SELF_TRAINING": "0"}, {"P2P_NODE_SELF_TRAINING": ""}):
            code, err, cfg = run_entrypoint(extra)
            self.assertEqual(code, 0, err)
            self.assertNotIn("self_training", cfg)

    def test_compose_passes_empty_sub_settings(self):
        # Compose passes ${VAR:-} as an empty string; empty means unset, also with the switch off.
        code, err, cfg = run_entrypoint({"P2P_NODE_SELF_TRAINING": "0", **{v: "" for v in ST_VARS}})
        self.assertEqual(code, 0, err)
        self.assertNotIn("self_training", cfg)

    def test_on_writes_eval_only_and_keeps_node_defaults(self):
        for shell in SHELLS:
            code, err, cfg = run_entrypoint({"P2P_NODE_SELF_TRAINING": "1", **{v: "" for v in ST_VARS}}, shell)
            self.assertEqual(code, 0, (shell, err))
            self.assertEqual(cfg["self_training"], {"enabled": True, "kinds": ["eval"]}, shell)
            got = node_accepts(cfg["self_training"])
            self.assertEqual((got["enabled"], got["kinds"], got["idle_after_s"]), (True, ["eval"], 600))

    def test_every_setting(self):
        extra = {"P2P_NODE_SELF_TRAINING": "1", "P2P_NODE_SELF_TRAINING_IDLE_AFTER_S": "120",
                 "P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY": "60",
                 "P2P_NODE_SELF_TRAINING_WINDOWS": "22:00-07:00,12:30-13:00",
                 "P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY": "0",
                 "P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS": "1"}
        for shell in SHELLS:
            code, err, cfg = run_entrypoint(extra, shell)
            self.assertEqual(code, 0, (shell, err))
            want = {"enabled": True, "kinds": ["eval"], "idle_after_s": 120, "max_minutes_per_day": 60,
                    "windows": ["22:00-07:00", "12:30-13:00"], "never_on_battery": False,
                    "allow_gpu_with_loaded_models": True}
            self.assertEqual(cfg["self_training"], want, shell)
            node_accepts(cfg["self_training"])

    def test_limits_are_accepted_and_agree_with_the_node(self):
        eight = ",".join(f"{h:02d}:00-{h:02d}:30" for h in range(8))
        for var, value in (("P2P_NODE_SELF_TRAINING_IDLE_AFTER_S", "60"), ("P2P_NODE_SELF_TRAINING_IDLE_AFTER_S", "86400"),
                           ("P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY", "1"),
                           ("P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY", "1440"),
                           ("P2P_NODE_SELF_TRAINING_WINDOWS", eight), ("P2P_NODE_SELF_TRAINING_WINDOWS", "23:59-00:00"),
                           ("P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY", "1"),
                           ("P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS", "0")):
            code, err, cfg = run_entrypoint({"P2P_NODE_SELF_TRAINING": "1", var: value})
            self.assertEqual(code, 0, (var, value, err))
            node_accepts(cfg["self_training"])

    def test_bad_values_exit_2_before_any_config_is_written(self):
        nine = ",".join(f"{h:02d}:00-{h:02d}:30" for h in range(9))
        cases = [
            ("P2P_NODE_SELF_TRAINING", v) for v in ("yes", "2", "true", " 1", "1 ", "01")
        ] + [
            ("P2P_NODE_SELF_TRAINING_IDLE_AFTER_S", v) for v in ("59", "86401", "0600", "1e3", "-60", "600.0", "6 00",
                                                                  "600\n", "100000")
        ] + [
            ("P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY", v) for v in ("0", "1441", "01", "60m", "99999")
        ] + [
            ("P2P_NODE_SELF_TRAINING_WINDOWS", v) for v in (
                "9:00-17:00", "+1:00-02:00", "24:00-01:00", "10:60-11:00", "22:00-22:00", nine, "09:00-17:00,",
                ",09:00-17:00", "09:00-17:00 ", '09:00-17:00","x', "09:00-17:00;10:00-11:00", "09:00 - 17:00",
                "09:00-17:00\n10:00-11:00", "*")
        ] + [
            (var, v) for var in ("P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY",
                                 "P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS")
            for v in ("2", "true", "yes", "-1")
        ]
        for var, value in cases:
            extra = {"P2P_NODE_SELF_TRAINING": "1"}
            extra[var] = value
            code, err, cfg = run_entrypoint(extra)
            self.assertEqual(code, 2, (var, value, err))
            self.assertIsNone(cfg, (var, value))
            self.assertIn(var, err, (var, value))  # the message names the variable, never echoes the value

    def test_sub_setting_without_the_switch_is_refused(self):
        for var in ST_VARS:
            for switch in ({}, {"P2P_NODE_SELF_TRAINING": "0"}):
                code, err, cfg = run_entrypoint({**switch, var: "1"})
                self.assertEqual(code, 2, (var, switch, err))
                self.assertIsNone(cfg)
                self.assertIn("need P2P_NODE_SELF_TRAINING=1", err)

    def test_config_stays_valid_json_with_every_optional_line(self):
        # The block sits among the other optional lines; status_listen stays last, so no trailing comma appears.
        code, err, cfg = run_entrypoint({"P2P_NODE_SELF_TRAINING": "1", "P2P_NODE_MAX_CPU_UTIL_PCT": "90",
                                         "P2P_NODE_SANDBOX_SOCKET": "/run/p2p-sandbox/sandbox.sock",
                                         "P2P_NODE_SELF_TRAINING_WINDOWS": "01:00-05:00"})
        self.assertEqual(code, 0, err)
        self.assertEqual(cfg["status_listen"], "127.0.0.1:8081")
        self.assertEqual(cfg["self_training"]["windows"], ["01:00-05:00"])
        self.assertEqual(list(cfg)[-1], "status_listen")



class ComposeSocket(unittest.TestCase):
    """P2P_NODE_COMPOSE_SOCKET (docs/features/compose-broker.md): Go node only, an absolute plain path, off by default."""

    def test_go_node_gets_compose_socket(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_COMPOSE_SOCKET": "/run/p2p-compose/compose.sock",
                                         "P2P_NODE_WEB_SOCKET": "/run/p2p-web/web.sock"})
        self.assertIsNotNone(cfg, err)
        self.assertEqual(cfg["compose_socket"], "/run/p2p-compose/compose.sock")
        self.assertEqual(list(cfg)[-1], "status_listen")

    def test_off_by_default_and_refused_elsewhere(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_COMPOSE_SOCKET": ""})
        self.assertIsNotNone(cfg, err)
        self.assertNotIn("compose_socket", cfg)
        # SECURITY: fail closed for a node language that does not forward compose_up_test, and for a path that is
        # not a plain absolute one (CWE-20, CWE-22).
        for extra in ({"P2P_NODE_COMPOSE_SOCKET": "/run/p2p-compose/compose.sock"},
                      {"P2P_NODE_LANG": "go", "P2P_NODE_COMPOSE_SOCKET": "relative.sock"},
                      {"P2P_NODE_LANG": "go", "P2P_NODE_COMPOSE_SOCKET": "/run/x;rm -rf /"}):
            code, err, cfg = run_entrypoint(extra)
            self.assertNotEqual(code, 0, extra)
            self.assertIsNone(cfg, extra)
            self.assertIn("P2P_NODE_COMPOSE_SOCKET", err)



class TlsPins(unittest.TestCase):
    """P2P_NODE_TLS_PIN_SHA256: one pin or up to four, comma-separated (backup pins, NODE-SPEC section 10)."""

    A, B = "a" * 64, "b" * 64

    def run_pin(self, pin, shell=SHELLS[0]):
        return run_entrypoint({"P2P_NODE_GATEWAY_URL": "https://gateway.example:8443", "P2P_NODE_TLS_PIN_SHA256": pin},
                              shell)

    def test_one_and_several_pins_are_written(self):
        for shell in SHELLS:
            for pin in (self.A, f"{self.A},{self.B}", ",".join([self.A] * 4)):
                code, err, cfg = self.run_pin(pin, shell)
                self.assertEqual(code, 0, err)
                self.assertEqual(cfg["tls"], {"pin_sha256": pin})

    def test_bad_lists_are_refused_before_any_config_is_written(self):
        # SECURITY: a bad entry never becomes "no pin" and nothing can break out of the JSON string (CWE-20, CWE-116).
        for pin in (f"{self.A},", f"{self.A},bad", ",".join([self.A] * 5), self.A.upper(), f"{self.A}, {self.B}",
                    f'{self.A}","x":"y'):
            code, err, cfg = self.run_pin(pin)
            self.assertNotEqual(code, 0, pin)
            self.assertIsNone(cfg, pin)
            self.assertIn("P2P_NODE_TLS_PIN_SHA256", err)



RUST_NODE = next((p for p in (ROOT / "P2P-AI-Nodes" / "Rust" / "target" / d / "p2pnode" for d in ("release", "debug"))
                  if p.is_file()), None)


@unittest.skipUnless(RUST_NODE and shutil.which("openssl"), "needs a built Rust node (cargo build) and the openssl CLI")
class RustNodeTakesTheTlsBlock(unittest.TestCase):
    """The tls block the entrypoint writes is accepted by the Rust node itself (the installers allow --ca-file and --pin
    with --lang rust since 2026-11-12). `p2pnode --print-capabilities` loads the config and builds the TLS client (it
    reads the CA file) without contacting the gateway."""

    def node(self, cfg: dict, tmp: Path) -> subprocess.CompletedProcess:
        cfg = dict(cfg, identity_key_file=str(tmp / "id.key"), enroll_token_file=str(tmp / "token"))
        (tmp / "token").write_text("t" * 32, encoding="utf-8")
        (tmp / "node.json").write_text(json.dumps(cfg), encoding="utf-8")
        return subprocess.run([str(RUST_NODE), "--config", str(tmp / "node.json"), "--print-capabilities"],
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin"})

    def test_ca_and_backup_pins(self):
        with tempfile.TemporaryDirectory(prefix="entrypoint-rust-") as d:
            tmp = Path(d)
            # A throwaway self-signed CA; nothing is ever sent to it.
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                            "-keyout", str(tmp / "ca.key"), "-out", str(tmp / "ca.pem"), "-days", "1", "-subj", "/CN=t"],
                           check=True, capture_output=True)
            code, err, cfg = run_entrypoint({"P2P_NODE_GATEWAY_URL": "https://gateway.example:8443",
                                             "P2P_NODE_TLS_CA_FILE": str(tmp / "ca.pem"),
                                             "P2P_NODE_TLS_PIN_SHA256": "a" * 64 + "," + "b" * 64})
            self.assertEqual(code, 0, err)
            r = self.node(cfg, tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("compression", r.stdout)
            # SECURITY: the node refuses what the entrypoint would refuse, and an unreadable CA (fail closed).
            bad = dict(cfg, tls=dict(cfg["tls"], pin_sha256=cfg["tls"]["pin_sha256"] + ",bad"))
            r = self.node(bad, tmp)
            self.assertEqual(r.returncode, 2)
            self.assertIn("pin_sha256", r.stderr)
            r = self.node(dict(cfg, tls=dict(cfg["tls"], ca_file=str(tmp / "missing.pem"))), tmp)
            self.assertNotEqual(r.returncode, 0)


class ServeMasterSwitch(unittest.TestCase):
    """ADR-032 phase 2 / ADR-037: P2P_NODE_SERVE_MASTER (0/1, default 0 = opt in) becomes serve_master, strictly."""

    def test_default_and_values(self):
        for extra, want in (({}, False), ({"P2P_NODE_SERVE_MASTER": ""}, False), ({"P2P_NODE_SERVE_MASTER": "1"}, True),
                            ({"P2P_NODE_SERVE_MASTER": "0"}, False)):
            code, err, cfg = run_entrypoint(extra)
            self.assertEqual(code, 0, err)
            self.assertIs(cfg["serve_master"], want, extra)

    def test_bad_value_refused(self):
        # SECURITY: no "false"/"yes" guessing; anything but 0 or 1 stops the node (CWE-20).
        for bad in ("false", "yes", "2", "1 "):
            code, err, cfg = run_entrypoint({"P2P_NODE_SERVE_MASTER": bad})
            self.assertNotEqual(code, 0, bad)
            self.assertIsNone(cfg)



class ServePublicNetwork(unittest.TestCase):
    """ADR-037 P4: P2P_NODE_SERVE_PUBLIC_NETWORK (0|1, default 0) becomes "serve_public_network" for the Go node."""

    def test_go_node_values(self):
        for raw, want in (("0", False), ("1", True), (None, False)):
            env = {"P2P_NODE_LANG": "go"}
            if raw is not None:
                env["P2P_NODE_SERVE_PUBLIC_NETWORK"] = raw
            code, err, cfg = run_entrypoint(env)
            self.assertIsNotNone(cfg, err)
            self.assertIs(cfg["serve_public_network"], want)

    def test_refused_values_and_other_languages(self):
        # SECURITY: strict 0/1 (CWE-20); a 1 the deprecated nodes would not honour is refused, not ignored.
        for bad in ("true", "yes", "2", "1 "):
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_SERVE_PUBLIC_NETWORK": bad})
            self.assertNotEqual(code, 0, bad)
            self.assertIsNone(cfg)
        code, _, cfg = run_entrypoint({"P2P_NODE_SERVE_PUBLIC_NETWORK": "1"})  # python
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)
        code, err, cfg = run_entrypoint({"P2P_NODE_SERVE_PUBLIC_NETWORK": "0"})  # python, 0 is fine
        self.assertEqual(code, 0, err)
        self.assertNotIn("serve_public_network", cfg)


class ConcurrencyFromOllama(unittest.TestCase):
    """ADR-048 A7: P2P_NODE_CONCURRENCY_FROM_OLLAMA (0|1, default 0) becomes "concurrency_from_ollama" (Go only)."""

    def test_go_node_values(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_CONCURRENCY_FROM_OLLAMA": "1"})
        self.assertIs(cfg["concurrency_from_ollama"], True, err)
        for raw in ("0", None):
            env = {"P2P_NODE_LANG": "go"}
            if raw is not None:
                env["P2P_NODE_CONCURRENCY_FROM_OLLAMA"] = raw
            code, err, cfg = run_entrypoint(env)
            self.assertIsNotNone(cfg, err)
            self.assertNotIn("concurrency_from_ollama", cfg)

    def test_refused_values_and_other_languages(self):
        # SECURITY: strict 0/1 (CWE-20, CWE-74); a 1 the other nodes would not honour is refused (fail closed).
        for bad in ("true", "yes", "2", "1 ", '1"'):
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_CONCURRENCY_FROM_OLLAMA": bad})
            self.assertNotEqual(code, 0, bad)
            self.assertIsNone(cfg)
        code, _, cfg = run_entrypoint({"P2P_NODE_CONCURRENCY_FROM_OLLAMA": "1"})  # python
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)


class OpenJoinAndPinOnly(unittest.TestCase):
    """ADR-037 P4: P2P_NODE_OPEN_JOIN (no token) and P2P_NODE_TLS_PIN_ONLY (trust by the advert's pin), Go node only."""

    PIN = "c" * 64
    BASE = {"P2P_NODE_LANG": "go", "P2P_NODE_GATEWAY_URL": "https://gw.example.org:8443"}

    def test_open_join_writes_no_token_file(self):
        env = dict(self.BASE, P2P_NODE_OPEN_JOIN="1", P2P_NODE_ENROLL_TOKEN="", P2P_NODE_TLS_PIN_SHA256=self.PIN,
                   P2P_NODE_TLS_PIN_ONLY="1")
        for shell in SHELLS:
            code, err, cfg = run_entrypoint(env, shell)
            self.assertIsNotNone(cfg, err)
            self.assertNotIn("enroll_token_file", cfg)
            self.assertEqual(cfg["tls"], {"pin_sha256": self.PIN, "pin_only": True})

    def test_open_join_refuses_a_token(self):
        # SECURITY: a token is never sent to a gateway found through discovery (CWE-522).
        code, err, cfg = run_entrypoint(dict(self.BASE, P2P_NODE_OPEN_JOIN="1"))  # base env carries a token
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)
        self.assertIn("without a token", err)

    def test_open_join_accepts_an_empty_token_file_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty, full = Path(tmp) / "empty", Path(tmp) / "full"
            empty.write_text("", encoding="utf-8")
            full.write_text("t" * 32, encoding="utf-8")
            base = dict(self.BASE, P2P_NODE_OPEN_JOIN="1", P2P_NODE_ENROLL_TOKEN="")
            code, err, cfg = run_entrypoint(dict(base, P2P_NODE_ENROLL_TOKEN_FILE=str(empty)))
            self.assertIsNotNone(cfg, err)
            self.assertNotIn("enroll_token_file", cfg)
            code, err, cfg = run_entrypoint(dict(base, P2P_NODE_ENROLL_TOKEN_FILE=str(full)))
            self.assertNotEqual(code, 0)
            self.assertIsNone(cfg)

    def test_without_open_join_a_token_is_still_required(self):
        code, err, cfg = run_entrypoint(dict(self.BASE, P2P_NODE_ENROLL_TOKEN=""))
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)

    def test_refused_values(self):
        no_tok = dict(self.BASE, P2P_NODE_ENROLL_TOKEN="")
        cases = [
            dict(no_tok, P2P_NODE_OPEN_JOIN="yes"),
            dict(no_tok, P2P_NODE_OPEN_JOIN="1", P2P_NODE_LANG="python"),
            dict(self.BASE, P2P_NODE_TLS_PIN_ONLY="1"),  # no pin: would trust any certificate (CWE-295)
            dict(self.BASE, P2P_NODE_TLS_PIN_ONLY="1", P2P_NODE_TLS_PIN_SHA256=self.PIN, P2P_NODE_TLS_CA_FILE="/etc/hosts"),
            dict(self.BASE, P2P_NODE_TLS_PIN_ONLY="true", P2P_NODE_TLS_PIN_SHA256=self.PIN),
            dict(self.BASE, P2P_NODE_TLS_PIN_ONLY="1", P2P_NODE_TLS_PIN_SHA256=self.PIN, P2P_NODE_LANG="python"),
        ]
        for env in cases:
            code, _, cfg = run_entrypoint(env)
            self.assertNotEqual(code, 0, env)
            self.assertIsNone(cfg, env)

    def test_pin_without_pin_only_is_unchanged(self):
        code, err, cfg = run_entrypoint(dict(self.BASE, P2P_NODE_TLS_PIN_SHA256=self.PIN))
        self.assertIsNotNone(cfg, err)
        self.assertEqual(cfg["tls"], {"pin_sha256": self.PIN})
        self.assertIn("enroll_token_file", cfg)


class NodeRole(unittest.TestCase):
    """ADR-037 P3: P2P_NODE_ROLE (both|models|tools, Go node only) becomes "role"; a tools node needs no Ollama."""

    def test_go_node_roles(self):
        for role in ("both", "models", "tools"):
            code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_ROLE": role})
            # The Go binary is not installed here: the exec at the end fails, after the config is written.
            self.assertIsNotNone(cfg, err)
            self.assertEqual(cfg["role"], role)
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go"})
        self.assertIsNotNone(cfg, err)
        self.assertEqual(cfg["role"], "both")

    def test_tools_node_needs_no_ollama_or_models(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_ROLE": "tools", "P2P_NODE_OLLAMA_URL": "",
                                         "P2P_NODE_MODELS": ""})
        self.assertIsNotNone(cfg, err)
        self.assertEqual((cfg["role"], cfg["allowed_models"]), ("tools", []))
        self.assertEqual(cfg["ollama_url"], "http://127.0.0.1:11434")
        # A models (or both) node still needs both settings.
        for role in ("models", "both"):
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_ROLE": role, "P2P_NODE_MODELS": ""})
            self.assertNotEqual(code, 0, role)
            self.assertIsNone(cfg)

    def test_refused_values_and_other_languages(self):
        # SECURITY: strict allow-list, and only the Go node knows the key (CWE-20).
        for bad in ("Tools", "admin", "tools ", "models,tools"):
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_ROLE": bad})
            self.assertNotEqual(code, 0, bad)
            self.assertIsNone(cfg)
        code, _, cfg = run_entrypoint({"P2P_NODE_ROLE": "tools"})  # python
        self.assertNotEqual(code, 0)
        code, err, cfg = run_entrypoint({})
        self.assertEqual(code, 0, err)
        self.assertNotIn("role", cfg)


class ModelEngine(unittest.TestCase):
    """ADR-038 E1: P2P_NODE_MODEL_ENGINE / P2P_NODE_NEXUS_URL / P2P_NODE_NEXUS_TOKEN_FILE (Go node only)."""

    def _token_file(self) -> str:
        d = tempfile.mkdtemp(prefix="nexus-token-")
        self.addCleanup(shutil.rmtree, d)
        p = Path(d) / "nexus_token"
        p.write_text("n" * 40 + "\n", encoding="utf-8")
        p.chmod(0o600)
        return str(p)

    def test_go_node_gets_the_engine_keys(self):
        tok = self._token_file()
        for engine in ("auto", "ollama", "nexus-proxy"):
            code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_MODEL_ENGINE": engine,
                                             "P2P_NODE_NEXUS_URL": "http://nexus-proxy:11435",
                                             "P2P_NODE_NEXUS_TOKEN_FILE": tok})
            self.assertIsNotNone(cfg, err)
            self.assertEqual((cfg["model_engine"], cfg["nexus_url"], cfg["nexus_token_file"]),
                             (engine, "http://nexus-proxy:11435", tok))
            # SECURITY: the token itself is never written into the config (CWE-798).
            self.assertNotIn("n" * 40, json.dumps(cfg))

    def test_nexus_max_tokens(self):
        """ADR-054 C1: P2P_NODE_NEXUS_MAX_TOKENS becomes the numeric key nexus_max_tokens; anything else is refused."""
        for v in ("1", "4096", "131072"):
            code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_NEXUS_MAX_TOKENS": v})
            self.assertIsNotNone(cfg, err)
            self.assertEqual(cfg["nexus_max_tokens"], int(v))
        for v in ("0", "131073", "999999", "01", "-1", "4096 ", "4e3", '1,"x":2', "1\n2"):
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_NEXUS_MAX_TOKENS": v})
            self.assertNotEqual(code, 0, v)
            self.assertIsNone(cfg, v)
        code, _, cfg = run_entrypoint({"P2P_NODE_NEXUS_MAX_TOKENS": "4096"})  # python node
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)

    def test_unset_writes_nothing(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_MODEL_ENGINE": "", "P2P_NODE_NEXUS_URL": "",
                                         "P2P_NODE_NEXUS_TOKEN_FILE": ""})
        self.assertIsNotNone(cfg, err)
        for k in ("model_engine", "nexus_url", "nexus_token_file", "nexus_max_tokens"):
            self.assertNotIn(k, cfg)

    def test_refused_values_and_other_languages(self):
        tok = self._token_file()
        bad = [
            {"P2P_NODE_MODEL_ENGINE": v} for v in ("nexus-runtime", "Auto", "auto ", "vllm", "ollama,nexus-proxy")
        ] + [
            {"P2P_NODE_MODEL_ENGINE": "nexus-proxy"},  # forced without a token
            {"P2P_NODE_NEXUS_URL": "http://nexus:11435/x?y"},
            {"P2P_NODE_NEXUS_URL": 'http://a",\"x":"1'},
            {"P2P_NODE_NEXUS_URL": "file:///etc/passwd"},
            {"P2P_NODE_NEXUS_TOKEN_FILE": "relative/token"},
            {"P2P_NODE_NEXUS_TOKEN_FILE": "/no/such/token"},
            {"P2P_NODE_NEXUS_TOKEN_FILE": tok + ";id"},
        ]
        for extra in bad:
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", **extra})
            self.assertNotEqual(code, 0, extra)
            self.assertIsNone(cfg, extra)
        code, _, cfg = run_entrypoint({"P2P_NODE_MODEL_ENGINE": "auto"})  # python
        self.assertNotEqual(code, 0)
        self.assertIsNone(cfg)


class Upstreams(unittest.TestCase):
    """ADR-039 M1c: P2P_NODE_UPSTREAMS_FILE / P2P_NODE_UPSTREAM_MODE / P2P_NODE_HELP_DEV_ORCHESTRATORS (Go only)."""

    def _file(self) -> str:
        d = tempfile.mkdtemp(prefix="upstreams-")
        self.addCleanup(shutil.rmtree, d)
        p = Path(d) / "upstreams.json"
        p.write_text("[]\n", encoding="utf-8")
        return str(p)

    def test_go_node_gets_the_keys(self):
        f = self._file()
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_UPSTREAMS_FILE": f,
                                         "P2P_NODE_UPSTREAM_MODE": "parallel", "P2P_NODE_HELP_DEV_ORCHESTRATORS": "ask"})
        self.assertIsNotNone(cfg, err)
        self.assertEqual((cfg["upstreams_file"], cfg["upstream_mode"], cfg["help_dev_orchestrators"]),
                         (f, "parallel", "ask"))

    def test_unset_writes_nothing(self):
        code, err, cfg = run_entrypoint({"P2P_NODE_LANG": "go", "P2P_NODE_UPSTREAMS_FILE": "",
                                         "P2P_NODE_UPSTREAM_MODE": "", "P2P_NODE_HELP_DEV_ORCHESTRATORS": ""})
        self.assertIsNotNone(cfg, err)
        for k in ("upstreams_file", "upstream_mode", "help_dev_orchestrators"):
            self.assertNotIn(k, cfg)

    def test_refused_values_and_other_languages(self):
        f = self._file()
        bad = [{"P2P_NODE_UPSTREAM_MODE": v} for v in ("Parallel", "round-robin", 'parallel",\"x":"1')] + [
            {"P2P_NODE_HELP_DEV_ORCHESTRATORS": v} for v in ("yes", "on", "auto ")] + [
            {"P2P_NODE_UPSTREAMS_FILE": "relative/upstreams.json"},
            {"P2P_NODE_UPSTREAMS_FILE": "/no/such/upstreams.json"},
            {"P2P_NODE_UPSTREAMS_FILE": f + '",\"x":"1'},
        ]
        for extra in bad:
            code, _, cfg = run_entrypoint({"P2P_NODE_LANG": "go", **extra})
            self.assertNotEqual(code, 0, extra)
            self.assertIsNone(cfg, extra)
        for extra in ({"P2P_NODE_UPSTREAMS_FILE": f}, {"P2P_NODE_UPSTREAM_MODE": "parallel"},
                      {"P2P_NODE_HELP_DEV_ORCHESTRATORS": "off"}):
            code, _, cfg = run_entrypoint(extra)  # python node
            self.assertNotEqual(code, 0, extra)
            self.assertIsNone(cfg, extra)


if __name__ == "__main__":
    unittest.main(verbosity=2)
