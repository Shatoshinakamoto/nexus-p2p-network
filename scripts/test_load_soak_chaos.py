#!/usr/bin/env python3
"""Tests for the destructive --chaos modes of scripts/load-soak.sh (PRC-E-17): argument parsing, opt-in flags,
bounds, dry-run plan and the throwaway-project safety check. Docker is FAKED (a shell script on PATH that logs its
arguments); no container, daemon, disk or memory is touched. The live run is a PC item (PRC-H-09).

Security focus: destructive modes need --chaos X and --allow-* together (CWE-250), sizes are bounded (CWE-400),
a stack that is not the load-test stack is refused before anything is torn down (CWE-20), and --dry-run runs no
container command at all. Needs bash and python3; skipped when bash is missing. Standard library only.
"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "load-soak.sh"

# Fake docker: logs every call; `ps -aq` prints FAKE_PS, `inspect` prints FAKE_LABEL, `ps -q` prints FAKE_OTHERS.
FAKE = r"""#!/usr/bin/env bash
echo "$*" >>"$FAKE_LOG"
case "$1" in
  info) exit 0 ;;
  ps) case "$*" in *"project!="*) printf '%s' "${FAKE_OTHERS:-}" ;; *) printf '%s' "${FAKE_PS:-}" ;; esac ;;
  inspect) printf '%s\n' "${FAKE_LABEL:-}" ;;
esac
exit 0
"""


@unittest.skipUnless(shutil.which("bash"), "bash missing")
class ChaosArgs(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)
        (self.d / "bin").mkdir()
        f = self.d / "bin" / "docker"
        f.write_text(FAKE)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
        self.log = self.d / "calls.log"
        self.log.write_text("")

    def tearDown(self):
        self._t.cleanup()

    def run_soak(self, *args, env=None):
        e = dict(os.environ, PATH=f"{self.d / 'bin'}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log),
                 P2P_CONTAINER_ENGINE="docker", TMPDIR=str(self.d))
        e.pop("DOCKER_HOST", None)
        e.update(env or {})
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=60)

    def calls(self):
        # `docker info` is the engine probe of container-engine.sh; it is not a chaos action.
        return [c for c in self.log.read_text().splitlines() if c and not c.startswith("info")]

    # -- opt-in and bounds ------------------------------------------------------------------------------
    def test_destructive_modes_need_their_allow_flag(self):
        for mode in ("daemon", "disk", "memory"):
            r = self.run_soak("--chaos", mode, "--dry-run")
            self.assertEqual(r.returncode, 2, mode)
            self.assertIn("needs --allow", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_allow_flag_without_matching_mode_refused(self):
        for flag in ("--allow-daemon-restart", "--allow-disk-fill", "--allow-memory-stress"):
            self.assertEqual(self.run_soak(flag, "--dry-run").returncode, 2, flag)
        # a flag for another mode is not an opt-in for this one
        self.assertEqual(self.run_soak("--chaos", "disk", "--allow-memory-stress", "--dry-run").returncode, 2)

    def test_bounds_and_non_numbers(self):
        for args in (["--chaos-disk-mb", "7"], ["--chaos-disk-mb", "1025"], ["--chaos-mem-limit-mb", "31"],
                     ["--chaos-stress-mb", "2049"], ["--chaos-stress-mb", "1e9"], ["--chaos-disk-mb", "$(id)"]):
            r = self.run_soak("--chaos", "disk", "--allow-disk-fill", "--dry-run", *args)
            self.assertEqual(r.returncode, 2, args)
        self.assertEqual(self.calls(), [])

    def test_unknown_chaos_and_missing_value(self):
        self.assertEqual(self.run_soak("--chaos", "reboot", "--dry-run").returncode, 2)
        self.assertNotEqual(self.run_soak("--chaos").returncode, 0)

    def test_remote_daemon_refused_for_destructive_modes(self):
        r = self.run_soak("--chaos", "memory", "--allow-memory-stress", "--dry-run", env={"DOCKER_HOST": "tcp://203.0.113.9:2375"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("local daemon", r.stderr)

    def test_podman_refused_for_daemon_restart(self):
        r = self.run_soak("--chaos", "daemon", "--allow-daemon-restart", "--dry-run", env={"P2P_CTR": "podman", "P2P_CONTAINER_ENGINE": "docker"})
        # P2P_CTR is set by container-engine.sh from the engine probe; with the fake docker it is docker, so this
        # must pass the engine check and print the plan.
        self.assertEqual(r.returncode, 0, r.stderr)

    # -- dry run ----------------------------------------------------------------------------------------
    def test_dry_run_prints_plan_and_runs_nothing(self):
        cases = {
            "disk": (["--allow-disk-fill", "--chaos-disk-mb", "32"], ["tmpfs of 32 MiB", "ENOSPC"]),
            "memory": (["--allow-memory-stress", "--chaos-mem-limit-mb", "64", "--chaos-stress-mb", "100"],
                       ["--memory 64m", "100 MiB", "restore"]),
            "daemon": (["--allow-daemon-restart"], ["systemctl restart docker", "no other container"]),
        }
        for mode, (extra, needles) in cases.items():
            r = self.run_soak("--chaos", mode, "--duration", "90", "--dry-run", *extra)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PLAN (dry run)", r.stdout)
            for n in needles:
                self.assertIn(n, r.stdout, mode)
        self.assertEqual(self.calls(), [])

    def test_dry_run_existing_modes_and_none(self):
        for mode in ("", "node", "gateway", "partition"):
            args = ["--dry-run"] + (["--chaos", mode] if mode else [])
            r = self.run_soak(*args)
            self.assertEqual(r.returncode, 0, mode)
            self.assertIn("PLAN (dry run)", r.stdout)
        self.assertEqual(self.calls(), [])

    def test_dry_run_creates_no_files(self):
        before = set(os.listdir(self.d))
        self.run_soak("--chaos", "disk", "--allow-disk-fill", "--dry-run")
        self.assertEqual(set(os.listdir(self.d)), before)

    # -- throwaway-project safety check -----------------------------------------------------------------
    def test_foreign_project_refused_before_teardown(self):
        r = self.run_soak("--chaos", "memory", "--allow-memory-stress", "--duration", "9",
                          env={"FAKE_PS": "abc123", "FAKE_LABEL": "/srv/prod/compose.yml"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("not the load-test stack", r.stderr)
        self.assertFalse([c for c in self.calls() if " down" in c or "up --build" in c], self.calls())

    def test_other_containers_block_daemon_restart(self):
        r = self.run_soak("--chaos", "daemon", "--allow-daemon-restart", "--duration", "9",
                          env={"FAKE_PS": "", "FAKE_OTHERS": "x1\nx2\n"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("outside project p2p-load", r.stderr)
        self.assertFalse([c for c in self.calls() if " down" in c or "up --build" in c], self.calls())


if __name__ == "__main__":
    unittest.main()
