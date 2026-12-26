#!/usr/bin/env python3
"""Unit tests for the test-report (--report) and saved-log (--logs) code of scripts/p2p.py.

Run: python3 -I scripts/test_p2p_runner.py   (standard library only; no Docker daemon needed)

What is tested and why (security focus):
- Secrets and private paths never reach a report or a saved log (CWE-532, CWE-200).
- Report and log files are owner-only and never written through a symbolic link (CWE-276, CWE-59).
- Tool output copied into a report is one printable line of bounded length (CWE-117).
- A report is written even when the test raises, and a missing report never reads as a pass.
- The Docker and Ollama output parsers accept only well-formed values.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import importlib.util
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RUNNER = Path(__file__).with_name("p2p.py")
SPEC = importlib.util.spec_from_file_location("p2p_runner", RUNNER)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load p2p.py")
P2P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P2P)

SECRET = "s3cr3t-" + "A" * 36  # shaped like secrets.token_urlsafe(32)
POSIX = os.name != "nt"


def no_tools(*_args, **_kwargs):
    """Stand-in for tool_output: every tool "fails", so tests never call git or docker."""
    return None


class CleanTextTests(unittest.TestCase):
    def test_control_characters_become_question_marks(self):
        self.assertEqual(P2P.clean_text("a\nb\x1b[31mc\td"), "a?b?[31mc?d")

    def test_long_values_are_cut(self):
        out = P2P.clean_text("x" * 1000, 50)
        self.assertEqual(len(out), 50)
        self.assertTrue(out.endswith("..."))


class RedactorTests(unittest.TestCase):
    def test_secret_and_paths_are_replaced_longest_first(self):
        r = P2P.Redactor()
        r.path("/home/user", "~")
        r.path("/home/user/tmp/run-1.env", "<env-file>")
        r.secret(SECRET)
        text = r(f"--env-file /home/user/tmp/run-1.env key={SECRET} cwd=/home/user/x")
        self.assertEqual(text, "--env-file <env-file> key=[redacted] cwd=~/x")

    def test_short_values_are_ignored(self):
        r = P2P.Redactor()
        r.secret("abc")
        self.assertEqual(r("abc abc"), "abc abc")


class OutputPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        for p in sorted(self.tmp.rglob("*"), reverse=True):
            p.unlink() if (p.is_file() or p.is_symlink()) else p.rmdir()
        self.tmp.rmdir()

    def test_private_file_is_owner_only_even_if_it_existed(self):
        target = self.tmp / "report.json"
        target.write_text("old")
        if POSIX:
            os.chmod(target, 0o644)
        P2P.write_private_file(target, b"new")
        self.assertEqual(target.read_bytes(), b"new")
        if POSIX:
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    @unittest.skipUnless(POSIX, "symlinks need privileges on Windows")
    def test_symlink_is_refused(self):
        victim = self.tmp / "victim"
        victim.write_text("keep")
        link = self.tmp / "report.json"
        link.symlink_to(victim)
        with self.assertRaises(RuntimeError):
            P2P.write_private_file(link, b"x")
        with self.assertRaises(RuntimeError):
            P2P.check_output_path(link, directory=False)
        self.assertEqual(victim.read_text(), "keep")
        dangling = self.tmp / "dangling.json"
        dangling.symlink_to(self.tmp / "nowhere")
        with self.assertRaises(RuntimeError):
            P2P.write_private_file(dangling, b"x")
        self.assertFalse((self.tmp / "nowhere").exists())

    def test_report_path_checks(self):
        with self.assertRaises(RuntimeError):
            P2P.check_output_path(self.tmp, directory=False)  # a directory
        with self.assertRaises(RuntimeError):
            P2P.check_output_path(self.tmp / "missing" / "r.json", directory=False)
        self.assertEqual(P2P.check_output_path(self.tmp / "r.json", directory=False), self.tmp / "r.json")

    def test_logs_dir_is_created_owner_only_and_must_be_a_directory(self):
        logs = P2P.check_output_path(self.tmp / "logs" / "run", directory=True)
        self.assertTrue(logs.is_dir())
        if POSIX:
            self.assertEqual(stat.S_IMODE(logs.stat().st_mode) & 0o077, 0)
        (self.tmp / "file").write_text("x")
        with self.assertRaises(RuntimeError):
            P2P.check_output_path(self.tmp / "file", directory=True)


class RunReportTests(unittest.TestCase):
    def make(self, **options):
        with mock.patch.object(P2P, "tool_output", no_tools):
            return P2P.RunReport("docker-p2p", options or {"model": "llama3.2:1b"})

    def test_steps_are_redacted_and_one_line(self):
        P2P.REDACT.secret(SECRET)
        rep = self.make()
        rep.step(["docker", "run", "-e", "K=" + SECRET, str(P2P.ROOT / "x"), "a\nb"], 0, 1.234)
        step = rep.to_dict(0)["steps"][0]
        self.assertEqual(step["command"], "docker run -e K=[redacted] <repo>" + os.sep + "x a?b")
        self.assertEqual(step["seconds"], 1.23)

    def test_result_first_failure_and_cleanup(self):
        rep = self.make()
        rep.step(["ok"], 0, 0)
        rep.step(["bad-1"], 3, 0)
        rep.step(["bad-2"], 4, 0)
        rep.phase = "cleanup"
        rep.step(["down"], 1, 0)
        d = rep.to_dict(3)
        self.assertEqual(d["schema"], P2P.REPORT_SCHEMA)
        self.assertEqual(d["result"], "fail")
        self.assertEqual(d["exit_code"], 3)
        self.assertEqual(d["first_failed_step"]["command"], "bad-1")
        self.assertIs(d["cleanup_ok"], False)
        self.assertEqual(self.make().to_dict(0)["result"], "pass")
        self.assertIsNone(self.make().to_dict(0)["cleanup_ok"])

    def test_step_count_is_bounded(self):
        rep = self.make()
        with mock.patch.object(P2P, "MAX_REPORT_STEPS", 3):
            for i in range(5):
                rep.step([str(i)], 0, 0)
        d = rep.to_dict(0)
        self.assertEqual(len(d["steps"]), 3)
        self.assertEqual(d["steps_not_recorded"], 2)

    def test_written_report_is_json_without_secrets(self):
        P2P.REDACT.secret(SECRET)
        rep = self.make(model="m")
        rep.fact("model", {"name": "m", "weights_sha256": "0" * 64})
        rep.fact("project", "p2p-ai-p2p-" + SECRET)
        rep.check("tail logged no prompt text", True)
        rep.step(["x", SECRET], 0, 0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            rep.write(path, 0)
            raw = path.read_text(encoding="ascii")
            if POSIX:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn(SECRET, raw)
        d = json.loads(raw)
        self.assertEqual(d["model"]["weights_sha256"], "0" * 64)
        self.assertEqual(d["checks"], [{"name": "tail logged no prompt text", "ok": True}])
        for key in ("source", "host", "tools", "started_utc", "finished_utc", "duration_seconds"):
            self.assertIn(key, d)


class WindowsAclTests(unittest.TestCase):
    """CWE-732: an entry set on an existing file or folder must not survive the owner-only step (no Windows needed)."""

    def acl_calls(self, returncode: int) -> list:
        done = mock.Mock(returncode=returncode, stdout="", stderr="denied")
        # Path is built first: with os.name patched, pathlib would pick the Windows class on Linux.
        path = Path("secret.env")
        with mock.patch.object(P2P.os, "name", "nt"), mock.patch.object(P2P.shutil, "which", return_value="icacls"), \
                mock.patch.object(P2P.getpass, "getuser", return_value="me"), \
                mock.patch.object(P2P.subprocess, "run", return_value=done) as run:
            P2P.secure_temp_file(path)
        return [c.args[0][2:] for c in run.call_args_list]

    def test_reset_runs_before_the_grant(self):
        self.assertEqual(self.acl_calls(0), [["/reset"], ["/inheritance:r", "/grant:r", "me:(F)"]])

    def test_a_failed_reset_stops_before_any_write(self):
        with self.assertRaises(RuntimeError):
            self.acl_calls(1332)

    def test_release_key_folder_is_reset_and_locked_before_keygen(self):
        text = (Path(__file__).resolve().parent / "release-pc.ps1").read_text(encoding="utf-8-sig")
        block = text[text.index("'rotate-key' {"):text.index("'delete-test-images' {")]
        order = [block.index(part) for part in ("icacls $kd /reset /t", "icacls $kd /inheritance:r", "'keygen'",
                                                "icacls $bk /inheritance:r", "Copy-Item (Join-Path $kd 'cosign.key')")]
        self.assertEqual(order, sorted(order))


class ParserTests(unittest.TestCase):
    def engine(self, line, cmd="docker"):
        calls = []

        def fake(args, **_kw):
            calls.append(args)
            return line

        # Hermetic: the engine choice is fixed here, not taken from whatever this machine has installed.
        with mock.patch.object(P2P, "tool_output", fake), mock.patch.object(P2P, "ctr", return_value=cmd), \
                mock.patch.object(P2P.container_engine, "flavor", return_value=cmd):
            info = P2P.docker_engine_info()
        self.assertEqual(calls[0][0], cmd)
        # SECURITY: only named fields are asked for, never the whole `docker info` (proxies, registries).
        self.assertTrue(all("{{json" not in a for a in calls[0]))
        return info

    def test_docker_engine_backends(self):
        wsl = self.engine("29.0.1\tDocker Desktop\t6.6.87.2-microsoft-standard-WSL2\tlinux\tx86_64\t16\t33452589056")
        self.assertEqual(wsl["backend"], "docker-desktop-wsl2")
        self.assertEqual(wsl["cpus"], 16)
        self.assertEqual(wsl["memory_bytes"], 33452589056)
        plain = self.engine("29.9.2\tUbuntu 24.04.5 LTS\t6.8.0\tlinux\tx86_64\t4\t8000000000")
        self.assertEqual(plain["backend"], "docker-engine")
        self.assertIsNone(self.engine("29.0.1\tonly three\tfields"))
        self.assertIsNone(self.engine(None))
        odd = self.engine("v\x1b]0;x\x07\tos\tk\tlinux\tarm64\tmany\t-1")
        self.assertNotIn("\x1b", odd["server_version"])
        self.assertIsNone(odd["cpus"])
        self.assertIsNone(odd["memory_bytes"])

    def test_podman_engine_backends(self):
        """Podman: its own info fields; a machine on WSL 2 or Hyper-V, or a local Linux Podman."""
        wsl = self.engine("5.6.2\tfedora\t6.6.87.2-microsoft-standard-WSL2\tlinux\tamd64\t8\t16000000000\ttrue", "podman")
        self.assertEqual(wsl["backend"], "podman-machine-wsl2")
        self.assertEqual(wsl["cpus"], 8)
        local = self.engine("5.6.2\tfedora\t6.17.1\tlinux\tamd64\t4\t8000000000\tfalse", "podman")
        self.assertEqual(local["backend"], "podman")
        self.assertIsNone(self.engine("5.6.2\tfedora\t6.17.1", "podman"))

    def test_ollama_model_facts(self):
        digest = "74701a8c35f6c8d9a4b91f3f3497643001d63e0c7a84e085bed452548fa88d45"
        answers = {
            "show": f"# Modelfile\n# FROM llama3.2:1b\nFROM /root/.ollama/models/blobs/sha256-{digest}\nPARAMETER x\n",
            "list": "NAME           ID              SIZE      MODIFIED\nllama3.2:1b    baf6a787fdff    1.3 GB    1 minute ago\n",
        }

        def fake(args, **_kw):
            return answers["show" if "show" in args else "list"]

        with mock.patch.object(P2P, "tool_output", fake):
            facts = P2P.ollama_model_facts(["docker", "compose"], {}, "p2p-ollama", "llama3.2:1b")
        self.assertEqual(facts, {"name": "llama3.2:1b", "weights_sha256": digest, "ollama_id": "baf6a787fdff"})
        answers["show"] = f"FROM /x/sha256-{digest}; rm -rf /\n"
        answers["list"] = "NAME ID\nllama3.2:1b not-an-id\n"
        with mock.patch.object(P2P, "tool_output", fake):
            facts = P2P.ollama_model_facts(["docker", "compose"], {}, "p2p-ollama", "llama3.2:1b")
        self.assertIsNone(facts["weights_sha256"])
        self.assertIsNone(facts["ollama_id"])

    def test_shard_model_pin_matches_the_compose_file(self):
        facts = P2P.shard_model_facts()
        self.assertRegex(facts["weights_sha256"] or "", r"^[0-9a-f]{64}$")
        compose = (P2P.ROOT / "deploy/sharded/compose.yml").read_text(encoding="utf-8")
        self.assertIn(facts["weights_sha256"], compose)
        self.assertIn(facts["file"], compose)


class SaveLogsTests(unittest.TestCase):
    def test_logs_are_redacted_owner_only_and_bounded(self):
        P2P.REDACT.secret(SECRET)
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake_compose.py"
            fake.write_text("import sys\nprint('gateway | key=' + sys.argv[1] + ' ' + 'y' * 5000)\n")
            logs = Path(tmp) / "logs"
            logs.mkdir()
            P2P.save_logs([sys.executable, "-I", str(fake), SECRET], {}, "proj-1", logs)
            text = (logs / "proj-1.log").read_text(encoding="utf-8")
            self.assertIn("key=[redacted]", text)
            self.assertNotIn(SECRET, text)
            if POSIX:
                self.assertEqual(stat.S_IMODE((logs / "proj-1.log").stat().st_mode), 0o600)
            with mock.patch.object(P2P, "MAX_LOG_BYTES", 100):
                P2P.save_logs([sys.executable, "-I", str(fake), SECRET], {}, "proj-2", logs)
            small = (logs / "proj-2.log").read_text(encoding="utf-8")
            self.assertTrue(small.startswith("[earlier log lines dropped"))
            self.assertLess(len(small), 200)

    def test_no_directory_means_nothing_is_saved(self):
        with mock.patch.object(P2P.subprocess, "run") as run:
            P2P.save_logs(["docker", "compose"], {}, "p", None)
        run.assert_not_called()


class DockerCommandTests(unittest.TestCase):
    def namespace(self, report):
        return argparse.Namespace(command="docker-node", keep=False, report=str(report), logs=None)

    def test_report_is_written_when_the_test_raises(self):
        def boom(_keep, _logs):
            P2P.run([sys.executable, "-I", "-c", "pass"])
            raise RuntimeError("compose exploded")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(P2P, "tool_output", no_tools), mock.patch.object(P2P, "docker_node", boom):
            report = Path(tmp) / "r.json"
            with self.assertRaises(RuntimeError):
                P2P.docker_command(self.namespace(report))
            d = json.loads(report.read_text(encoding="ascii"))
        self.assertEqual(d["result"], "fail")
        self.assertEqual(d["exit_code"], 2)
        self.assertEqual(len(d["steps"]), 1)
        self.assertIsNone(P2P.REPORT)

    def test_pass_without_a_written_report_is_exit_2(self):
        def ok(_keep, _logs):
            return 0

        def broken_write(_self, _path, _code):
            raise OSError("disk full")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(P2P, "tool_output", no_tools), mock.patch.object(P2P, "docker_node", ok), \
                mock.patch.object(P2P.RunReport, "write", broken_write):
            self.assertEqual(P2P.docker_command(self.namespace(Path(tmp) / "r.json")), 2)

    def test_failure_code_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(P2P, "tool_output", no_tools), \
                mock.patch.object(P2P, "docker_node", lambda _k, _l: 7):
            report = Path(tmp) / "r.json"
            self.assertEqual(P2P.docker_command(self.namespace(report)), 7)
            self.assertEqual(json.loads(report.read_text(encoding="ascii"))["exit_code"], 7)


class DockerMultiTests(unittest.TestCase):
    """docker-multi (docs/commands/p2p-docker-multi.md): phase order, PEER_B hand-over, cleanup."""

    def fake_run(self, first_phase_lines):
        calls = []

        def run(args, env=None, cwd=P2P.ROOT):
            calls.append(("run", list(args)))
            return 0

        def run_capture(args, env=None, cwd=P2P.ROOT):
            calls.append(("phase", list(args)))
            return 0, (first_phase_lines if len([c for c in calls if c[0] == "phase"]) == 1 else [])

        return calls, run, run_capture

    def multi(self, lines, **kw):
        calls, run, run_capture = self.fake_run(lines)
        with mock.patch.object(P2P, "run", run), mock.patch.object(P2P, "run_capture", run_capture):
            code = P2P.docker_multi(False, "python", None, **kw)
        return code, calls

    @staticmethod
    def step(call):
        kind, args = call
        if kind == "phase":
            phase = next(a.split("=", 1)[1] for a in args if a.startswith("SMOKE_PHASE="))
            peer = next((a for a in args if a.startswith("SMOKE_PEER_B=")), "")
            return ("phase " + phase + (" " + peer if peer else "")).strip()
        tail = args[args.index("--env-file") + 2:]
        return " ".join(a for a in tail if a not in ("--profile", "test-multi"))

    def test_bad_node_language_is_refused_before_anything_runs(self):
        with mock.patch.object(P2P, "run") as run:
            self.assertEqual(P2P.docker_multi(False, "perl", None), 2)
        run.assert_not_called()

    def test_phases_run_in_order_and_the_peer_id_is_passed_on(self):
        code, calls = self.multi(["multi-node smoke, phase both", "PEER_B=abc123"])
        self.assertEqual(code, 0)
        steps = [self.step(c) for c in calls]
        self.assertEqual(steps[:3], ["config --quiet", "build", "up --no-build --wait --wait-timeout 180 -d"])
        self.assertEqual(steps[3:], [
            "phase both", "stop mock-ollama-b", "phase b-ollama-down",
            "up --no-build --no-deps --wait --wait-timeout 90 -d mock-ollama-b", "stop node-b", "phase b-node-down",
            "up --no-build --no-deps --wait --wait-timeout 90 -d node-b", "phase b-back SMOKE_PEER_B=abc123",
            # PRC-B-04: the overload phase, then a third node (profile multi3) and its phase.
            "phase overload",
            "multi3 up --no-build --no-deps --wait --wait-timeout 120 -d mock-ollama-c node-c", "phase three-nodes",
            "multi3 down --volumes --remove-orphans"])
        # Every smoke run is --no-deps, so it cannot restart the node a phase stopped.
        for kind, args in calls:
            if kind == "phase":
                self.assertIn("--no-deps", args)

    def test_a_malformed_peer_line_stops_the_test_but_not_the_cleanup(self):
        code, calls = self.multi(["PEER_B=ABC123", "PEER_B=abc12$", "PEER_B=abc1234"])
        self.assertEqual(code, 1)
        steps = [self.step(c) for c in calls]
        self.assertEqual(steps[-2:], ["phase both", "multi3 down --volumes --remove-orphans"])

    def test_no_build_skips_the_build_and_secrets_stay_off_command_lines(self):
        code, calls = self.multi(["PEER_B=abc123"], build=False)
        self.assertEqual(code, 0)
        self.assertNotIn("build", [self.step(c) for c in calls])
        joined = " ".join(" ".join(args) for _, args in calls)
        self.assertNotIn("GATEWAY_ADMIN_KEY=", joined)



class DockerFederationTests(unittest.TestCase):
    """docker-federation (docs/commands/p2p-docker-federation.md): step order, hub key hand-over, cleanup."""

    KEY = "ab" * 32

    def federation(self, setup_lines, smoke_code=0, site=False, **kw):
        calls = []
        env_text = []

        def run(args, env=None, cwd=P2P.ROOT):
            calls.append(list(args))
            if "up" in args and "hub" not in args:
                # The members start only after the key is in the env file.
                env_text.append(Path(args[args.index("--env-file") + 1]).read_text(encoding="ascii"))
            return smoke_code if ("smoke-fed" in args or "smoke-site" in args) else 0

        def run_capture(args, env=None, cwd=P2P.ROOT):
            calls.append(list(args))
            return 0, setup_lines

        with mock.patch.object(P2P, "run", run), mock.patch.object(P2P, "run_capture", run_capture):
            code = (P2P.docker_hub_site if site else P2P.docker_federation)(False, "python", None, **kw)
        steps = []
        for args in calls:
            tail = args[args.index("--env-file") + 2:]
            phase = next((a.split("=", 1)[1] for a in tail if a.startswith("SMOKE_PHASE=")), "")
            words = [a for a in tail if a not in ("--profile", "test-fed") and not a.startswith("SMOKE_PHASE=")
                     and a != "-e"]
            steps.append(" ".join(words) + (" " + phase if phase else ""))
        return code, steps, calls, env_text

    def test_bad_node_language_is_refused_before_anything_runs(self):
        with mock.patch.object(P2P, "run") as run:
            self.assertEqual(P2P.docker_federation(False, "perl", None), 2)
        run.assert_not_called()

    def test_steps_run_in_order_and_the_hub_key_reaches_the_env_file(self):
        code, steps, calls, env_text = self.federation(["fed-setup", "FED_HUB_KEY=" + self.KEY])
        self.assertEqual(code, 0)
        self.assertEqual(steps, [
            "config --quiet", "build", "run --rm --no-deps fed-init", "up --no-build --no-deps -d hub",
            "run --rm --no-deps fed-setup", "up --no-build --wait --wait-timeout 180 -d",
            "run --rm --no-deps smoke-fed pending", "run --rm --no-deps smoke-fed routed",
            "run --rm --no-deps smoke-fed revoke", "restart hub", "run --rm --no-deps smoke-fed restart",
            "down --volumes --remove-orphans"])
        self.assertEqual(len(env_text), 1)
        self.assertIn("FED_HUB_KEY=" + self.KEY + "\n", env_text[0])
        for name in P2P.FEDERATION_SECRETS:
            self.assertRegex(env_text[0], "(?m)^" + name + "=.{16,}$")
        # Secrets never appear on a command line (CWE-214).
        joined = " ".join(" ".join(a) for a in calls)
        self.assertNotIn("ADMIN_KEY=", joined)

    def via_reach(self, keygen_lines, checks_code=0):
        """docker-federation --via-reach with mocked Docker calls; returns (code, steps, env file texts)."""
        calls, env_text = [], []

        def run(args, env=None, cwd=P2P.ROOT):
            calls.append(list(args))
            if "fed-init" in args:
                env_text.append(Path(args[args.index("--env-file") + 1]).read_text(encoding="ascii"))
            return 0

        def run_capture(args, env=None, cwd=P2P.ROOT):
            calls.append(list(args))
            return 0, (keygen_lines if "reach-keygen" in args else ["FED_HUB_KEY=" + self.KEY])

        checked = []
        with mock.patch.object(P2P, "run", run), mock.patch.object(P2P, "run_capture", run_capture), \
                mock.patch.object(P2P, "_federation_reach_checks", lambda b, e, rid: checked.append(rid) or checks_code):
            code = P2P.docker_federation(False, "python", None, via_reach=True)
        steps = [" ".join(a for a in args[args.index("--env-file") + 2:] if a not in ("--profile", "test-fed", "-e")
                          and not a.startswith("SMOKE_PHASE=")) for args in calls]
        return code, steps, env_text, checked, calls

    def test_via_reach_hands_the_reach_id_on_and_checks_the_relay_path(self):
        rid = "cd" * 20
        code, steps, env_text, checked, calls = self.via_reach([rid + " " + rid + ".reach.p2p-ai.invalid"])
        self.assertEqual(code, 0)
        self.assertEqual(steps[:6], ["config --quiet", "build", "run --rm --no-deps reach-keygen",
                                     "run --rm --no-deps reach-tls-init", "run --rm --no-deps fed-init",
                                     "up --no-build --no-deps -d " + " ".join(P2P.FEDERATION_REACH_SERVICES) + " hub"])
        self.assertIn("FED_HUB_REACH_ID=" + rid + "\n", env_text[0])
        self.assertEqual(checked, [rid])
        self.assertIn(str(P2P.ROOT / "deploy/compose.federation-reach.yml"), calls[0])
        self.assertEqual(steps[-1], "down --volumes --remove-orphans")

    def test_via_reach_refuses_a_bad_reach_id_and_still_cleans_up(self):
        for lines in (["AB" * 20], ["cd" * 19], ["cd" * 20, "ef" * 20], [], ["cd" * 20 + "\nX=1"]):
            code, steps, env_text, checked, _ = self.via_reach(lines)
            self.assertEqual(code, 1, lines)
            self.assertEqual(steps[-2:], ["run --rm --no-deps reach-keygen", "down --volumes --remove-orphans"])
            self.assertEqual((env_text, checked), ([], []))

    def test_via_reach_returns_a_failed_path_check(self):
        code, _, _, checked, _ = self.via_reach(["cd" * 20], checks_code=1)
        self.assertEqual((code, checked), (1, ["cd" * 20]))

    def test_a_bad_or_repeated_key_line_stops_the_test_but_not_the_cleanup(self):
        for lines in (["FED_HUB_KEY=" + "AB" * 32], ["FED_HUB_KEY=" + self.KEY + "\nX=1"],
                      ["FED_HUB_KEY=" + self.KEY, "FED_HUB_KEY=" + "cd" * 32], ["FED_HUB_KEY=" + self.KEY[:-2]], []):
            code, steps, _, env_text = self.federation(lines)
            self.assertEqual(code, 1, lines)
            self.assertEqual(steps[-2:], ["run --rm --no-deps fed-setup", "down --volumes --remove-orphans"])
            self.assertEqual(env_text, [])

    def test_a_failing_phase_is_returned_and_cleanup_still_runs(self):
        code, steps, _, _ = self.federation(["FED_HUB_KEY=" + self.KEY], smoke_code=1)
        self.assertEqual(code, 1)
        self.assertIn("run --rm --no-deps smoke-fed pending", steps)
        self.assertNotIn("restart hub", steps)
        self.assertEqual(steps[-1], "down --volumes --remove-orphans")

    def test_no_build_skips_the_build(self):
        code, steps, _, _ = self.federation(["FED_HUB_KEY=" + self.KEY], build=False)
        self.assertEqual(code, 0)
        self.assertNotIn("build", steps)

    def test_hub_site_adds_the_site_steps_and_its_secret(self):
        # docker-hub-site (docs/commands/p2p-docker-hub-site.md): the site's keys after the hub's key,
        # then only the pending and routed phases, then the site smoke; the site's admin key is per run.
        code, steps, calls, env_text = self.federation(["FED_HUB_KEY=" + self.KEY], site=True)
        self.assertEqual(code, 0)
        self.assertEqual(steps, [
            "config --quiet", "build", "run --rm --no-deps fed-init", "up --no-build --no-deps -d hub",
            "run --rm --no-deps fed-setup", "run --rm --no-deps site-setup",
            "up --no-build --wait --wait-timeout 180 -d",
            "run --rm --no-deps smoke-fed pending", "run --rm --no-deps smoke-fed routed",
            "run --rm --no-deps smoke-site", "down --volumes --remove-orphans"])
        self.assertTrue(any("compose.hub-site.yml" in a for a in calls[0]))
        self.assertTrue(calls[0][calls[0].index("-p") + 1].startswith("p2p-ai-hubsite-"))
        self.assertRegex(env_text[0], "(?m)^SITE_ADMIN_KEY=.{16,}$")
        joined = " ".join(" ".join(a) for a in calls)
        self.assertNotIn("SITE_ADMIN_KEY=", joined)

    def test_hub_site_failure_still_cleans_up(self):
        code, steps, _, _ = self.federation(["FED_HUB_KEY=" + self.KEY], smoke_code=1, site=True)
        self.assertEqual(code, 1)
        self.assertNotIn("run --rm --no-deps smoke-site", steps)
        self.assertEqual(steps[-1], "down --volumes --remove-orphans")


class DockerNegativeTests(unittest.TestCase):
    """docker-negative (docs/commands/p2p-docker-negative.md): step order, --no-build, cleanup after a failure."""

    def negative(self, smoke_code=0, **kw):
        calls = []

        def run(args, env=None, cwd=P2P.ROOT):
            calls.append(list(args))
            return smoke_code if "smoke-negative" in args and "run" in args else 0

        with mock.patch.object(P2P, "run", run):
            code = P2P.docker_negative(False, "python", None, **kw)
        steps = []
        for args in calls:
            tail = args[args.index("--env-file") + 2:]
            steps.append(" ".join(a for a in tail if a not in ("--profile", "test-negative")))
        return code, steps, calls

    def test_bad_node_language_is_refused_before_anything_runs(self):
        with mock.patch.object(P2P, "run") as run:
            self.assertEqual(P2P.docker_negative(False, "perl", None), 2)
        run.assert_not_called()

    def test_steps_run_in_order_with_the_negative_overlay(self):
        code, steps, calls = self.negative()
        self.assertEqual(code, 0)
        self.assertEqual(steps, ["config --quiet", "build", "up --no-build --wait --wait-timeout 180 -d",
                                 "run --rm --no-deps smoke-negative", "down --volumes --remove-orphans"])
        for args in calls:
            self.assertIn(str(P2P.ROOT / "deploy/compose.negative.yml"), args)
            self.assertNotIn("GATEWAY_ENROLL_TOKEN=", " ".join(args))

    def test_a_failing_smoke_is_returned_and_cleanup_still_runs(self):
        code, steps, _ = self.negative(smoke_code=1, build=False)
        self.assertEqual(code, 1)
        self.assertNotIn("build", steps)
        self.assertEqual(steps[-1], "down --volumes --remove-orphans")


class DockerRestartTests(unittest.TestCase):
    """docker-restart (docs/commands/p2p-docker-restart.md): phase order, key deletion, PEER hand-over, cleanup."""

    def restart(self, lines, node_lang="python", fail_step="", **kw):
        """Run docker_restart with run/run_capture faked; ``fail_step`` makes the first matching step fail."""
        calls = []

        def run(args, env=None, cwd=P2P.ROOT):
            calls.append(("run", list(args)))
            return 1 if fail_step and fail_step in " ".join(map(str, args)) else 0

        def run_capture(args, env=None, cwd=P2P.ROOT):
            calls.append(("phase", list(args)))
            return 0, (lines if len([c for c in calls if c[0] == "phase"]) == 1 else [])

        with mock.patch.object(P2P, "run", run), mock.patch.object(P2P, "run_capture", run_capture):
            code = P2P.docker_restart(False, node_lang, None, **kw)
        return code, [self.step(c) for c in calls], calls

    @staticmethod
    def step(call):
        kind, args = call
        if kind == "phase":
            phase = next(a.split("=", 1)[1] for a in args if a.startswith("SMOKE_PHASE="))
            peer = next((a for a in args if a.startswith("SMOKE_PEER=")), "")
            return ("phase " + phase + (" " + peer if peer else "")).strip()
        tail = args[args.index("--env-file") + 2:]
        return " ".join(a for a in tail if a not in ("--profile", "test-restart"))

    def test_bad_node_language_is_refused_before_anything_runs(self):
        with mock.patch.object(P2P, "run") as run:
            self.assertEqual(P2P.docker_restart(False, "../perl", None), 2)
        run.assert_not_called()

    def test_phases_run_in_order_keys_are_deleted_and_the_peer_is_passed_on(self):
        code, steps, calls = self.restart(["restart smoke, phase before", "PEER=abc123"], node_lang="rust")
        self.assertEqual(code, 0)
        up = "up --no-build --no-deps --wait --wait-timeout 90 -d "
        self.assertEqual(steps, [
            "config --quiet", "build", "up --no-build --wait --wait-timeout 180 -d",
            "phase before",
            "stop gateway", up + "gateway", "phase gateway-restarted SMOKE_PEER=abc123",
            "stop gateway", "run --rm --no-deps keytool /gw/gateway-node.key", up + "gateway",
            "phase gateway-key-rotated SMOKE_PEER=abc123",
            "stop node", up + "node", "phase node-restarted SMOKE_PEER=abc123",
            "stop node", "run --rm --no-deps keytool /node/node-rust.key", up + "node",
            "phase node-key-rotated SMOKE_PEER=abc123",
            "down --volumes --remove-orphans"])
        for kind, args in calls:
            self.assertIn(str(P2P.ROOT / "deploy/compose.restart.yml"), args)
            # Every one-shot container is --no-deps, so it cannot restart a service a step stopped.
            if kind == "phase" or "keytool" in args:
                self.assertIn("--no-deps", args)

    def test_a_malformed_peer_line_stops_the_test_but_not_the_cleanup(self):
        code, steps, _ = self.restart(["PEER=ABC123", "PEER=abc12$", "PEER=abc1234", "PEER_B=abc123"])
        self.assertEqual(code, 1)
        self.assertEqual(steps[-2:], ["phase before", "down --volumes --remove-orphans"])

    def test_a_missing_key_file_stops_the_test_before_the_gateway_starts_again(self):
        code, steps, _ = self.restart(["PEER=abc123"], fail_step="keytool /gw/gateway-node.key")
        self.assertEqual(code, 1)
        self.assertEqual(steps[-3:], ["stop gateway", "run --rm --no-deps keytool /gw/gateway-node.key",
                                      "down --volumes --remove-orphans"])
        self.assertNotIn("phase gateway-key-rotated SMOKE_PEER=abc123", steps)

    def test_no_build_skips_the_build_and_secrets_stay_off_command_lines(self):
        code, steps, calls = self.restart(["PEER=abc123"], build=False)
        self.assertEqual(code, 0)
        self.assertNotIn("build", steps)
        joined = " ".join(" ".join(map(str, args)) for _, args in calls)
        for name in ("GATEWAY_ADMIN_KEY=", "GATEWAY_ENROLL_TOKEN=", "GATEWAY_SIGNING_KEY="):
            self.assertNotIn(name, joined)



class RootlessPodmanLimitsTests(unittest.TestCase):
    """Rootless Podman without delegated cgroup controllers stops before any build (PC finding 2026-12-12)."""

    @staticmethod
    def fake_info(rootless: str, controllers: str | None):
        def fake(args, **_kwargs):
            fmt = args[-1]
            if "Rootless" in fmt:
                return rootless
            if "CgroupControllers" in fmt:
                return controllers
            return None
        return fake

    def check(self, flavor: str, rootless: str, controllers: str | None):
        with mock.patch.object(P2P, "tool_output", self.fake_info(rootless, controllers)), \
                mock.patch.object(P2P.container_engine, "flavor", return_value=flavor):
            return P2P.rootless_podman_limits_problem("podman")

    def test_wsl_machine_without_controllers_is_refused(self):
        problem = self.check("podman", "true", "")
        self.assertIsNotNone(problem)
        self.assertIn("memory, pids, cpu", problem)
        self.assertIn("Docker Desktop", problem)

    def test_partial_delegation_names_only_the_missing_ones(self):
        problem = self.check("podman", "true", "cpuset cpu io")
        self.assertIn("memory, pids", problem)
        self.assertNotIn("cpu not", problem)

    def test_full_delegation_rootful_and_docker_pass(self):
        self.assertIsNone(self.check("podman", "true", "cpuset cpu io memory hugetlb pids"))
        self.assertIsNone(self.check("podman", "false", ""))
        self.assertIsNone(self.check("docker", "true", ""))

    def test_unreadable_info_leaves_the_error_to_the_normal_steps(self):
        self.assertIsNone(self.check("podman", "true", None))

    def test_docker_command_stops_with_exit_3_before_building(self):
        called = []
        a = argparse.Namespace(command="docker-node", keep=False, report=None, logs=None)
        err = io.StringIO()
        with mock.patch.object(P2P, "rootless_podman_limits_problem", return_value="no controllers"), \
                mock.patch.object(P2P, "docker_node", lambda *x, **k: called.append(1) or 0), \
                contextlib.redirect_stderr(err):
            self.assertEqual(P2P.docker_command(a), 3)
        self.assertEqual(called, [])
        self.assertIn("Cannot run docker-node: no controllers", err.getvalue())


class LatencyBaselineTests(unittest.TestCase):
    """docker-p2p --latency-baseline (docs/commands/latency-baseline.md)."""

    def test_out_of_range_is_refused_before_anything_runs(self):
        with mock.patch.object(P2P, "run") as run:
            for n in (-1, P2P.MAX_BASELINE_REQUESTS + 1):
                self.assertEqual(P2P.docker_p2p("llama3.2:1b", False, "python", None, n), 2)
            run.assert_not_called()

    def test_secrets_only_in_the_environment_and_numbers_reach_the_report(self):
        seen = {}

        def fake_run(args, *, env=None, cwd=None):
            seen["args"], seen["env"] = list(map(str, args)), env
            out = Path(args[args.index("--out") + 1])
            seen["mode"] = stat.S_IMODE(out.stat().st_mode)
            out.write_text(json.dumps({"schema": 1, "gateway": [{"family": "x", "count": 3}]}), encoding="utf-8")
            return 0

        other = "m3tr1cs-" + "B" * 36
        with mock.patch.object(P2P, "tool_output", no_tools), mock.patch.object(P2P, "run", fake_run):
            P2P.REPORT = P2P.RunReport("docker-p2p", {"model": "llama3.2:1b"})
            try:
                code = P2P.latency_baseline(sys.executable, {"P2P_GATEWAY_HOST_PORT": "18080"}, SECRET, other,
                                            "llama3.2:1b", 5)
                fact = P2P.REPORT.facts.get("latency_baseline")
            finally:
                P2P.REPORT = None
        self.assertEqual(code, 0)
        joined = " ".join(seen["args"])
        self.assertNotIn(SECRET, joined)
        self.assertNotIn(other, joined)
        self.assertIn("--gateway http://127.0.0.1:18080", joined)
        self.assertIn("--requests 5", joined)
        self.assertEqual(seen["env"]["GATEWAY_ADMIN_KEY"], SECRET)
        self.assertEqual(seen["env"]["GATEWAY_METRICS_TOKEN"], other)
        if POSIX:
            self.assertEqual(seen["mode"], 0o600)
        self.assertEqual(fact, {"schema": 1, "gateway": [{"family": "x", "count": 3}]})
        self.assertFalse(Path(seen["args"][seen["args"].index("--out") + 1]).exists(), "temporary file left behind")


class GpuBackendTests(unittest.TestCase):
    """docker-p2p --backend gpu (PRC-A-14, docs/features/docker-gpu-backend.md). Docker is faked: no GPU is touched."""

    def run_p2p(self, **kw):
        seen = {"calls": [], "override": None, "envs": []}

        def fake_run(args, *, env=None, cwd=None):
            args = list(map(str, args))
            seen["calls"].append(args)
            seen["envs"].append(env)
            if "-f" in args and seen["override"] is None:
                files = [args[i + 1] for i, a in enumerate(args) if a == "-f"]
                if len(files) == 2:
                    seen["override_path"] = Path(files[1])
                    seen["override"] = Path(files[1]).read_text(encoding="ascii")
            # Fail the first real command so the function stops right after `config --quiet`.
            return 1

        err = io.StringIO()
        with mock.patch.object(P2P, "run", fake_run), mock.patch.object(P2P, "ctr", return_value="docker"), \
                mock.patch.object(P2P, "save_logs"), contextlib.redirect_stderr(err):
            code = P2P.docker_p2p("llama3.2:1b", False, "python", None, 0, **kw)
        return code, seen, err.getvalue()

    def test_override_reserves_gpu_devices_and_bounds_jobs(self):
        text = P2P.gpu_compose_override(1)
        self.assertIn("devices:", text)
        self.assertIn("count: 1\n", text)
        self.assertIn("capabilities: [gpu]", text)
        self.assertIn("reservations:", text)
        self.assertIn('OLLAMA_NUM_PARALLEL: "1"', text)
        self.assertIn('OLLAMA_MAX_LOADED_MODELS: "1"', text)
        self.assertIn("OLLAMA_LOAD_TIMEOUT: 2m", text)
        self.assertIn("OLLAMA_KEEP_ALIVE: 5m", text)
        self.assertIn("count: 2\n", P2P.gpu_compose_override(2))
        self.assertEqual(P2P.gpu_stack_env()["GATEWAY_NODE_MAX_INFLIGHT"], "1")

    def test_rocm_override_maps_kfd_and_dri_and_bounds_jobs(self):
        text = P2P.gpu_compose_override(1, vendor="rocm")
        self.assertIn("devices:", text)
        self.assertIn("- /dev/kfd", text)
        self.assertIn("- /dev/dri", text)
        self.assertIn("group_add:", text)
        self.assertIn("- video", text)
        self.assertIn("- render", text)
        self.assertNotIn("capabilities: [gpu]", text)
        self.assertIn('OLLAMA_NUM_PARALLEL: "1"', text)
        self.assertIn('OLLAMA_MAX_LOADED_MODELS: "1"', text)
        self.assertIn("OLLAMA_LOAD_TIMEOUT: 2m", text)
        self.assertIn("OLLAMA_KEEP_ALIVE: 5m", text)
        code, seen, err = self.run_p2p(backend="gpu", gpu_vendor="rocm")
        self.assertEqual(code, 1)
        self.assertIn("(rocm)", err)
        self.assertIn("- /dev/kfd", seen["override"])
        self.assertFalse(seen["override_path"].exists(), "temporary override left behind")

    def test_bad_counts_are_refused(self):
        for bad in (0, -1, P2P.GPU_MAX_COUNT + 1, True, "1", 1.5, None):
            with self.assertRaises(ValueError):
                P2P.gpu_compose_override(bad)
        for bad_vendor in ("tpu", "metal", "ROCM", ""):
            with self.assertRaises(ValueError):
                P2P.gpu_compose_override(1, vendor=bad_vendor)

    def test_cpu_is_the_default_and_adds_nothing(self):
        code, seen, err = self.run_p2p()
        self.assertEqual(code, 1)
        self.assertIsNone(seen["override"])
        self.assertNotIn("GPU", err)
        for env in seen["envs"]:
            self.assertNotIn("GATEWAY_NODE_MAX_INFLIGHT", env)
        for args in seen["calls"]:
            self.assertEqual(args.count("-f"), 1)

    def test_gpu_backend_warns_adds_override_and_cleans_up(self):
        code, seen, err = self.run_p2p(backend="gpu", gpu_count=1)
        self.assertEqual(code, 1)
        self.assertIn("may also draw your screen", err)
        self.assertIn("count: 1\n", seen["override"])
        self.assertIn("capabilities: [gpu]", seen["override"])
        self.assertEqual(seen["envs"][0]["GATEWAY_NODE_MAX_INFLIGHT"], "1")
        self.assertEqual(seen["envs"][0]["GATEWAY_DEFAULT_CONTEXT_TOKENS"], str(P2P.GPU_CONTEXT_TOKENS))
        self.assertFalse(seen["override_path"].exists(), "temporary override left behind")

    def test_refusals_run_nothing(self):
        for kw in ({"backend": "tpu"}, {"backend": "gpu", "gpu_count": 0},
                   {"backend": "gpu", "gpu_count": P2P.GPU_MAX_COUNT + 1}, {"backend": "cpu", "gpu_count": 2},
                   {"backend": "cpu", "gpu_vendor": "rocm"}, {"backend": "gpu", "gpu_vendor": "metal"}):
            code, seen, _ = self.run_p2p(**kw)
            self.assertEqual(code, 2, kw)
            self.assertEqual(seen["calls"], [], kw)

    def test_parser_defaults_to_cpu(self):
        with mock.patch.object(sys, "argv", ["p2p.py", "docker-p2p", "--help"]), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
            P2P.main()
        self.assertIn("--backend", out.getvalue())
        self.assertIn("--gpu-count", out.getvalue())
        self.assertIn("--gpu-vendor", out.getvalue())


class NoPullSeedTests(unittest.TestCase):
    """docker-p2p --no-pull (copy the model from a local Ollama models folder; docs/commands/p2p-docker-smoke.md)."""

    def make_models(self, root: Path, name=("registry.ollama.ai", "library", "granite4"), tag="3b",
                    digests=None, manifests_root="manifests") -> Path:
        digests = digests or ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
        manifest = root / manifests_root / Path(*name) / tag
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({"config": {"digest": digests[0]},
                                        "layers": [{"digest": d} for d in digests[1:]]}), encoding="utf-8")
        (root / "blobs").mkdir()
        for d in digests:
            if P2P.BLOB_DIGEST_RE.fullmatch(d):
                (root / "blobs" / ("sha256-" + d[7:])).write_bytes(b"x")
        return root

    def test_library_model_lists_its_manifest_and_blobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            self.assertEqual(P2P.model_manifest_files(root, "granite4:3b"),
                             ("registry.ollama.ai/library/granite4", "3b", ["sha256-" + "a" * 64, "sha256-" + "b" * 64],
                              "manifests/registry.ollama.ai/library/granite4/3b"))

    def test_ollama_040_manifests_v2_layout_is_found(self):
        # PC run 2026-12-12: Ollama 0.40.22 on Windows writes manifests-v2/ollama.com/...; the copy still
        # lands in the registry.ollama.ai layout the stack's Ollama reads.
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp), name=("ollama.com", "library", "qwen2.5"), tag="0.5b",
                                    manifests_root="manifests-v2")
            self.assertEqual(P2P.model_manifest_files(root, "qwen2.5:0.5b"),
                             ("registry.ollama.ai/library/qwen2.5", "0.5b", ["sha256-" + "a" * 64, "sha256-" + "b" * 64],
                              "manifests-v2/ollama.com/library/qwen2.5/0.5b"))

    def test_missing_model_error_names_every_layout_tried(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            with self.assertRaises(ValueError) as cm:
                P2P.model_manifest_files(root, "other:1b")
            for rel in ("manifests-v2/ollama.com/library/other/1b", "manifests/registry.ollama.ai/library/other/1b"):
                self.assertIn(rel, str(cm.exception))

    def test_namespaced_and_default_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp), name=("registry.ollama.ai", "user", "m"), tag="latest")
            self.assertEqual(P2P.model_manifest_files(root, "user/m")[:2], ("registry.ollama.ai/user/m", "latest"))

    def test_traversal_and_odd_names_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            for bad in ("../granite4:3b", "granite4:../3b", "a/b/c/d:1", ".hidden:1", "granite4:", "x/../y:1"):
                with self.assertRaises(ValueError, msg=bad):
                    P2P.model_manifest_files(root, bad)

    def test_missing_model_and_missing_blob_are_plain_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            with self.assertRaisesRegex(ValueError, "pull it there first"):
                P2P.model_manifest_files(root, "other:1b")
            (root / "blobs" / ("sha256-" + "b" * 64)).unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                P2P.model_manifest_files(root, "granite4:3b")

    def test_a_digest_that_is_not_sha256_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp), digests=["sha256:" + "a" * 64, "sha256:../../etc/passwd"])
            with self.assertRaisesRegex(ValueError, "not sha256"):
                P2P.model_manifest_files(root, "granite4:3b")

    @unittest.skipUnless(POSIX, "symbolic links need privileges on Windows")
    def test_symlinked_manifest_or_blob_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp) / "m")
            blob = root / "blobs" / ("sha256-" + "b" * 64)
            blob.unlink()
            blob.symlink_to(Path(tmp) / "elsewhere")
            (Path(tmp) / "elsewhere").write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                P2P.model_manifest_files(root, "granite4:3b")

    @unittest.skipUnless(POSIX, "symbolic links need privileges on Windows")
    def test_ollama_040_linux_manifest_link_into_blobs_is_followed(self):
        # Cloud replay 2026-12-19: Ollama 0.40.13 on Linux stores manifests-v2/<...>/<tag> as a link to the
        # manifest's own sha256-named blob; the copy reads that blob, after checking its hash.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            digests = ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
            raw = json.dumps({"config": {"digest": digests[0]}, "layers": [{"digest": digests[1]}]}).encode()
            (root / "blobs").mkdir()
            for d in digests:
                (root / "blobs" / ("sha256-" + d[7:])).write_bytes(b"x")
            name = "sha256-" + hashlib.sha256(raw).hexdigest()
            (root / "blobs" / name).write_bytes(raw)
            link = root / "manifests-v2" / "ollama.com" / "library" / "llama3.2" / "1b"
            link.parent.mkdir(parents=True)
            link.symlink_to(Path("../../../../blobs") / name)
            self.assertEqual(P2P.model_manifest_files(root, "llama3.2:1b"),
                             ("registry.ollama.ai/library/llama3.2", "1b",
                              ["sha256-" + "a" * 64, "sha256-" + "b" * 64], "blobs/" + name))
            # SECURITY: a blob whose bytes do not match its name is refused (NIST SI-7).
            (root / "blobs" / name).write_bytes(raw + b" ")
            with self.assertRaisesRegex(ValueError, "does not match its blob name"):
                P2P.model_manifest_files(root, "llama3.2:1b")

    @unittest.skipUnless(POSIX, "symbolic links need privileges on Windows")
    def test_manifest_link_outside_blobs_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "m"
            (root / "blobs").mkdir(parents=True)
            outside = Path(tmp) / ("sha256-" + "c" * 64)
            outside.write_text("{}", encoding="utf-8")
            link = root / "manifests-v2" / "ollama.com" / "library" / "x" / "1b"
            link.parent.mkdir(parents=True)
            link.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                P2P.model_manifest_files(root, "x:1b")

    def test_seed_runs_a_locked_down_copy_container_with_argv_only(self):
        calls = []

        def fake_tool(args, **_kwargs):
            if args[-1] == "p2p-ollama":
                return "c0ffee"
            if args[:2] == ["docker", "inspect"]:
                return "sha256:" + "c" * 64
            return "proj_p2p_ollama_data"

        def fake_run(args, *, env=None, cwd=None):
            calls.append(list(map(str, args)))
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            with mock.patch.object(P2P, "tool_output", fake_tool), mock.patch.object(P2P, "run", fake_run):
                self.assertEqual(P2P.seed_model(["docker", "compose"], {}, "proj", root, "granite4:3b"), 0)
        copy = calls[0]
        for flag in ("--network", "none", "--cap-drop", "ALL", "--read-only", "no-new-privileges:true"):
            self.assertIn(flag, copy)
        self.assertIn(f"type=bind,src={root},dst=/seed,readonly", copy)
        self.assertIn("type=volume,src=proj_p2p_ollama_data,dst=/dst", copy)
        # The script is the fixed text; the paths come after it as separate arguments.
        i = copy.index(P2P.SEED_SCRIPT)
        self.assertEqual(copy[i + 1:], ["sh", "registry.ollama.ai/library/granite4", "3b",
                                        "manifests/registry.ollama.ai/library/granite4/3b",
                                        "sha256-" + "a" * 64, "sha256-" + "b" * 64])
        self.assertIn("sha256sum -c", P2P.SEED_SCRIPT)
        self.assertEqual(calls[1][-4:], ["ollama", "run", "granite4:3b", "Reply with exactly: ready"])

    def test_seed_stops_when_the_volume_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_models(Path(tmp))
            with mock.patch.object(P2P, "tool_output", no_tools), mock.patch.object(P2P, "run") as run:
                self.assertEqual(P2P.seed_model(["docker", "compose"], {}, "proj", root, "granite4:3b"), 2)
                run.assert_not_called()


class E2EAndBrowserStageTests(unittest.TestCase):
    """docker-p2p --e2e-check and --browser: secrets only in child environments (CWE-214)."""

    def test_e2e_check_gets_the_admin_key_through_the_environment(self):
        seen = {}

        def fake_run(args, *, env=None, cwd=None):
            seen["args"], seen["env"] = list(map(str, args)), env
            return 0

        with mock.patch.object(P2P, "run", fake_run):
            self.assertEqual(P2P.e2e_check_stage(sys.executable, {"P2P_GATEWAY_HOST_PORT": "18080"}, SECRET, "m:1"), 0)
        self.assertNotIn(SECRET, " ".join(seen["args"]))
        self.assertIn("http://127.0.0.1:18080", seen["args"])
        self.assertEqual(seen["env"]["E2E_ADMIN_KEY"], SECRET)

    def test_browser_stage_passes_the_password_by_environment_and_drops_other_secrets(self):
        seen = {}

        def fake_run(args, *, env=None, cwd=None):
            seen["args"], seen["env"], seen["cwd"] = list(map(str, args)), env, cwd
            return 0

        env = {"GATEWAY_ADMIN_KEY": "other-secret", "WEB_ADMIN_PASSWORD": "x", "PATH": os.environ.get("PATH", "")}
        with mock.patch.object(P2P, "run", fake_run), mock.patch.object(P2P, "port_open", lambda *_: False), \
                mock.patch.object(P2P.shutil, "which", lambda _n: "/usr/bin/npx"), \
                mock.patch.object(P2P.Path, "is_dir", lambda _p: True):
            self.assertEqual(P2P.browser_stage(env, "13000", "m:1", "a@example.test", SECRET, None), 0)
        self.assertNotIn(SECRET, " ".join(seen["args"]))
        self.assertEqual(seen["env"]["E2E_WEB_ADMIN_PASSWORD"], SECRET)
        self.assertEqual(seen["env"]["E2E_COMPOSE_WEB_URL"], "http://127.0.0.1:13000")
        self.assertNotIn("GATEWAY_ADMIN_KEY", seen["env"])
        self.assertNotIn("WEB_ADMIN_PASSWORD", seen["env"])
        self.assertIn("http://127.0.0.1:11434/api/tags", seen["env"]["E2E_OLLAMA_PROBES"])
        self.assertTrue(str(seen["cwd"]).endswith(os.path.join("P2P-AI-Web", "TypeScript")))

    def test_browser_stage_leaves_out_a_host_ollama_port(self):
        seen = {}

        def fake_run(args, *, env=None, cwd=None):
            seen["env"] = env
            return 0

        with mock.patch.object(P2P, "run", fake_run), mock.patch.object(P2P, "port_open", lambda *_: True), \
                mock.patch.object(P2P.shutil, "which", lambda _n: "/usr/bin/npx"), \
                mock.patch.object(P2P.Path, "is_dir", lambda _p: True):
            P2P.browser_stage({}, "13000", "m:1", "a@example.test", SECRET, None)
        self.assertNotIn("11434/api/tags,http://localhost", seen["env"]["E2E_OLLAMA_PROBES"])
        self.assertNotIn("127.0.0.1:11434", seen["env"]["E2E_OLLAMA_PROBES"])
        self.assertIn("http://p2p-ollama:11434/api/tags", seen["env"]["E2E_OLLAMA_PROBES"])


class DevStackTests(unittest.TestCase):
    """dev up|down|status (PRC-G-26): the generated plan and the commands, with docker faked."""

    def test_plan_is_hardened_and_shares_one_store(self):
        doc = P2P.dev_compose_plan()
        store = P2P.DEV_STORE_VOLUME
        self.assertEqual(list(k for k in doc["volumes"] if k == store), [store])
        for name, svc in doc["services"].items():
            self.assertIs(svc["privileged"], False, name)
            self.assertEqual(svc["cap_drop"], ["ALL"], name)
            self.assertIn("no-new-privileges:true", svc["security_opt"], name)
            self.assertTrue(svc["read_only"], name)
            self.assertTrue(any(v.startswith(store + ":") and v.endswith(":rw") for v in svc["volumes"]), name)
            for port in svc.get("ports", []):
                self.assertTrue(port.startswith("127.0.0.1:"), port)
            if name != "projects-init":
                self.assertEqual(svc["user"], P2P.DEV_UID_GID, name)
        self.assertEqual(doc["services"]["projects-init"]["network_mode"], "none")
        self.assertNotIn("/var/run/docker.sock", json.dumps(doc))

    def test_no_secret_values_in_plan(self):
        text = json.dumps(P2P.dev_compose_plan())
        self.assertIn("${GATEWAY_ADMIN_KEY:?", text)
        self.assertNotIn("0.0.0.0:8080:", text)

    def test_bad_port_and_lang_rejected(self):
        for kw in ({"port": 80}, {"port": 70000}, {"node_lang": "x;rm"}):
            with self.assertRaises(ValueError):
                P2P.dev_compose_plan(**kw)

    def _args(self, action, **kw):
        base = dict(dev_action=action, dry_run=False, port=8080, node_lang="python", env_file=None, purge=False,
                    service=None, argv=[], launch_file=None, force=False, debug_port=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_dry_run_starts_nothing(self):
        out = io.StringIO()
        with mock.patch.object(P2P, "run") as run, contextlib.redirect_stdout(out):
            self.assertEqual(P2P.dev_command(self._args("up", dry_run=True)), 0)
        run.assert_not_called()
        self.assertIn("p2p-ai-dev", out.getvalue())

    def test_up_down_status_call_compose(self):
        calls = []
        def fake(args, **_kw):
            calls.append(list(args))
            return 0
        with mock.patch.object(P2P, "run", fake), mock.patch.object(P2P, "ctr", lambda: "docker"), \
                mock.patch.object(P2P.container_engine, "compose", lambda _c=None: ["docker", "compose"]):
            for action, purge in (("up", False), ("down", False), ("down", True), ("status", False)):
                self.assertEqual(P2P.dev_command(self._args(action, purge=purge)), 0)
        self.assertIn("--wait", calls[0])
        self.assertNotIn("--volumes", calls[1])
        self.assertIn("--volumes", calls[2])
        self.assertEqual(calls[3][-1], "ps")
        self.assertTrue(all("p2p-ai-dev" in c for c in calls))

    def test_missing_env_file_is_refused(self):
        self.assertEqual(P2P.dev_command(self._args("up", env_file=Path("/nonexistent/x.env"))), 2)

    # --- dev debug / dev exec (PRC-H-11) ---
    def _fake_engine(self, calls):
        def fake(args, **_kw):
            calls.append(list(args))
            return 0
        return (mock.patch.object(P2P, "run", fake), mock.patch.object(P2P, "ctr", lambda: "docker"),
                mock.patch.object(P2P.container_engine, "compose", lambda _c=None: ["docker", "compose"]),
                contextlib.redirect_stderr(io.StringIO()))

    def test_normal_plan_has_no_debugger(self):
        text = json.dumps(P2P.dev_compose_plan())
        for word in ("dlv", "debugpy", "2345", "5678", "SYS_PTRACE", "dev-debug"):
            self.assertNotIn(word, text)

    def test_debug_overlay_is_loopback_only_and_pinned(self):
        for svc, port in (("gateway", 2345), ("tools-node", 5678)):
            doc = P2P.dev_debug_overlay(P2P.dev_compose_plan(), svc, port + 1)
            s = doc["services"][svc]
            self.assertIn(f"127.0.0.1:{port + 1}:{port}", s["ports"])
            for pr in s["ports"]:
                self.assertTrue(pr.startswith("127.0.0.1:"), pr)
            self.assertIs(s["privileged"], False)
            self.assertEqual(s["cap_drop"], ["ALL"])
            self.assertTrue(s["read_only"])
            self.assertTrue(s["image"].endswith("dev-debug"))
            self.assertTrue(set(s["build"]["args"].values()) <= {P2P.DEBUG_DELVE_VERSION, P2P.DEBUG_DEBUGPY_VERSION})
        self.assertEqual(P2P.dev_debug_overlay(P2P.dev_compose_plan(), "gateway", 2345)["services"]["gateway"]["cap_add"],
                         ["SYS_PTRACE"])
        self.assertNotIn("cap_add", P2P.dev_debug_overlay(P2P.dev_compose_plan(), "tools-node", 5678)["services"]["tools-node"])

    def test_debug_overlay_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            P2P.dev_debug_overlay(P2P.dev_compose_plan(), "ide", 2345)
        with self.assertRaises(ValueError):
            P2P.dev_debug_overlay(P2P.dev_compose_plan(), "gateway", 80)
        with self.assertRaises(ValueError):
            P2P.dev_debug_overlay(P2P.dev_compose_plan(node_lang="go"), "tools-node", 5678)

    def test_launch_config(self):
        go = P2P.dev_launch_config("gateway", 2345)["configurations"][0]
        self.assertEqual((go["request"], go["host"], go["port"]), ("attach", "127.0.0.1", 2345))
        py = P2P.dev_launch_config("tools-node", 5678)["configurations"][0]
        self.assertEqual(py["connect"], {"host": "127.0.0.1", "port": 5678})

    def test_debug_writes_launch_file_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "launch.json"
            calls = []
            m1, m2, m3, m4 = self._fake_engine(calls)
            with m1, m2, m3, m4:
                self.assertEqual(P2P.dev_command(self._args("debug", service="gateway", launch_file=str(target))), 0)
                self.assertEqual(json.loads(target.read_text())["configurations"][0]["port"], 2345)
                if os.name != "nt":
                    self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                n = len(calls)
                target.write_text("keep")
                self.assertEqual(P2P.dev_command(self._args("debug", service="gateway", launch_file=str(target))), 2)
                self.assertEqual(target.read_text(), "keep")
                self.assertEqual(len(calls), n)          # nothing started when the path is refused
                self.assertEqual(P2P.dev_command(self._args("debug", service="gateway", launch_file=str(target),
                                                            force=True)), 0)
                self.assertIn("configurations", target.read_text())
            self.assertIn("up", calls[0])
            self.assertEqual(calls[0][-1], "gateway")

    def test_debug_refuses_symlink_and_missing_args(self):
        with tempfile.TemporaryDirectory() as d:
            real = Path(d) / "real"
            real.write_text("keep")
            link = Path(d) / "link.json"
            link.symlink_to(real)
            with mock.patch.object(P2P, "run") as run, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(P2P.dev_command(self._args("debug", service="gateway", launch_file=str(link),
                                                            force=True)), 2)
                self.assertEqual(P2P.dev_command(self._args("debug", service="gateway")), 2)
                self.assertEqual(P2P.dev_command(self._args("debug", service="ide", launch_file=str(real))), 2)
            run.assert_not_called()
            self.assertEqual(real.read_text(), "keep")

    def test_debug_python_builds_base_image_first_and_warns(self):
        with tempfile.TemporaryDirectory() as d:
            calls = []
            m1, m2, m3, _ = self._fake_engine(calls)
            err = io.StringIO()
            with m1, m2, m3, contextlib.redirect_stderr(err):
                self.assertEqual(P2P.dev_command(self._args("debug", service="tools-node",
                                                            launch_file=str(Path(d) / "l.json"))), 0)
            self.assertEqual(calls[0][:2], ["docker", "build"])
            self.assertIn("CODE EXECUTION", err.getvalue())

    def test_exec_passes_argv_list_without_shell(self):
        calls = []
        m1, m2, m3, m4 = self._fake_engine(calls)
        with m1, m2, m3, m4:
            self.assertEqual(P2P.dev_command(self._args("exec", service="gateway",
                                                        argv=["--", "ls", "-l", "a; rm -rf /"])), 0)
            self.assertEqual(P2P.dev_command(self._args("exec", service="projects-init", argv=["ls"])), 2)
            self.assertEqual(P2P.dev_command(self._args("exec", service="gateway", argv=["--"])), 2)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][calls[0].index("gateway"):], ["gateway", "ls", "-l", "a; rm -rf /"])
        self.assertNotIn("--privileged", calls[0])
        self.assertNotIn("sh", calls[0][calls[0].index("gateway"):])

    def test_cli_parses_exec_remainder(self):
        with mock.patch.object(P2P, "dev_command", lambda a: print(a.service, a.argv) or 0), \
                mock.patch.object(sys, "argv", ["p2p.py", "dev", "exec", "gateway", "--", "ls", "-l"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(P2P.main(), 0)
        self.assertIn("gateway", out.getvalue())
        self.assertIn("'ls', '-l'", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=1)
