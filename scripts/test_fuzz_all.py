#!/usr/bin/env python3
"""Tests of scripts/fuzz_all.py and of the workflow that runs it (.github/workflows/fuzz.yml).

Purpose: a fuzz job that finds no tests, or takes a crash for a pass, looks exactly like a good one. These tests cover
finding the tests, judging the output of Go, keeping findings out of a public log, and the limits of the workflow.
Input: files of this checkout and small made-up folders. No network; Go is never started here.
Run: python3 -I scripts/test_fuzz_all.py. Dependencies: standard library only.
Security: NIST SSDF PW.8 (honest results), CWE-200 (findings stay private), NIST AC-6 (rights of the workflow).
"""
import contextlib
import importlib.util
import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("fuzz_all", ROOT / "scripts" / "fuzz_all.py")
fuzz_all = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fuzz_all)

GOOD = "fuzz: elapsed: 3s, execs: 120 (40/sec), new interesting: 1 (total: 9)\nPASS\nok  \tx\t3.1s\n"
CRASH = ("fuzz: elapsed: 1s, execs: 7 (7/sec)\n--- FAIL: FuzzX (1.0s)\n    --- FAIL: FuzzX (0.0s)\n        x_test.go:9: secret-stack\n"
         "    Failing input written to testdata/fuzz/FuzzX/0123456789abcdef\nFAIL\n")
LATE = "fuzz: elapsed: 3s, execs: 9 (3/sec)\n--- FAIL: FuzzX (3.0s)\n    context deadline exceeded\nFAIL\n"


class Find(unittest.TestCase):
    """Which tests are run."""

    def test_finds_every_fuzz_test_of_the_repository(self):
        found = {(t.module, t.name) for t in fuzz_all.find_targets(ROOT, list(fuzz_all.MODULES))}
        self.assertIn(("P2P-AI-Gateways/Go", "FuzzParseChatRequest"), found)
        self.assertIn(("P2P-AI-Nodes/Go", "FuzzReadHead"), found)
        # A fuzz test in another module would never run: the list of modules has to grow with it.
        for path in ROOT.rglob("go.mod"):
            module = path.parent.relative_to(ROOT).as_posix()
            if "node_modules" not in path.parts and module not in fuzz_all.MODULES and "HistoryTest" not in path.parts:
                self.assertEqual(fuzz_all.find_targets(ROOT, [module]), [], module)

    def test_skips_testdata_and_filters_by_name(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "m/p/testdata").mkdir(parents=True)
            (root / "m/go.mod").write_text("module m\n")
            text = "package p\nfunc FuzzA(f *testing.F) {}\nfunc FuzzB(f *testing.F) {}\nfunc fuzzC(f *testing.F) {}\n"
            (root / "m/p/p_test.go").write_text(text)
            (root / "m/p/testdata/q_test.go").write_text(text)
            self.assertEqual([t.name for t in fuzz_all.find_targets(root, ["m"])], ["FuzzA", "FuzzB"])
            self.assertEqual(fuzz_all.find_targets(root, ["m"], "^FuzzB$"), [("m", "./p", "FuzzB")])
            for wrong in ("..", "m/p"):
                with self.assertRaises(ValueError):
                    fuzz_all.find_targets(root, [wrong])


class Judge(unittest.TestCase):
    """What counts as a pass."""

    def test_results(self):
        for code, output, expected in (
            (0, GOOD, "ok"),
            (0, "testing: warning: no fuzz tests to fuzz\nPASS\n", "broken"),
            (1, CRASH, "fault"),
            (1, LATE, "retry"),
            (1, LATE + CRASH, "fault"),
            (1, "--- FAIL: FuzzX (0.00s)\n    --- FAIL: FuzzX/seed#0 (0.00s)\nFAIL\n", "fault"),
            (1, "FAIL\tx [build failed]\n", "broken"),
            (None, GOOD, "broken"),
        ):
            self.assertEqual(fuzz_all.judge(code, output)[0], expected, output)

    def run_main(self, answers, *options):
        """Run main() for one made-up test with the given answers of Go; return exit code and printed text."""
        out = io.StringIO()
        target = fuzz_all.Target("m", "./p", "FuzzX")
        with mock.patch.object(fuzz_all, "find_targets", return_value=[target]), \
                mock.patch.object(fuzz_all, "run_target", side_effect=answers), contextlib.redirect_stdout(out):
            return fuzz_all.main(list(options)), out.getvalue()

    def test_a_late_end_gets_one_more_run_and_no_more(self):
        self.assertEqual(self.run_main([(1, LATE), (0, GOOD)])[0], 0)
        self.assertEqual(self.run_main([(1, LATE), (1, LATE)])[0], 1)

    def test_private_findings_are_not_printed(self):
        code, text = self.run_main([(1, CRASH)], "--private-findings")
        self.assertEqual(code, 1)
        self.assertIn("FuzzX: FAILED", text)
        self.assertNotIn("secret-stack", text)
        self.assertNotIn("0123456789abcdef", text)
        self.assertIn("secret-stack", self.run_main([(1, CRASH)])[1])

    def test_nothing_found_and_wrong_options_are_errors(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fuzz_all.main(["--run", "NoSuchFuzzTest"]), 2)
            for wrong in (["--seconds", "0"], ["--run", "("], ["--module", "../x"]):
                with self.assertRaises(SystemExit) as stop:
                    fuzz_all.main(wrong)
                self.assertEqual(stop.exception.code, 2)


@unittest.skipIf(fuzz_all.os.name == "nt", "uses a shell script in place of Go")
class Stop(unittest.TestCase):
    """A test that hangs is ended together with its workers."""

    def test_a_hang_is_stopped_with_its_children(self):
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / "go"
            # Stands in for Go: starts a worker that keeps the output open, then hangs.
            fake.write_text("#!/bin/sh\nsleep 60 &\nsleep 60\n")
            fake.chmod(0o755)
            env = {"PATH": f"{folder}:{fuzz_all.os.environ['PATH']}"}
            with mock.patch.dict(fuzz_all.os.environ, env), mock.patch.object(fuzz_all, "EXTRA_SECONDS", 0):
                started = fuzz_all.time.monotonic()
                code, _ = fuzz_all.run_target(Path(folder), fuzz_all.Target(".", "./p", "FuzzX"), 1)
            self.assertIsNone(code)
            self.assertLess(fuzz_all.time.monotonic() - started, 20)


class Workflow(unittest.TestCase):
    """The limits of the weekly job, compared as text (no YAML package in CI)."""

    text = (ROOT / ".github/workflows/fuzz.yml").read_text(encoding="utf-8")

    def test_limits(self):
        self.assertIn("\npermissions:\n  contents: read\n", self.text)
        self.assertNotIn("write", re.sub(r"#.*", "", self.text))
        self.assertNotIn("upload-artifact", re.sub(r"#.*", "", self.text))
        self.assertIn("--private-findings", re.sub(r"#.*", "", self.text))
        self.assertNotRegex(self.text, r"(?m)^  (push|pull_request|pull_request_target):")
        for action in re.findall(r"uses: (\S+)", self.text):
            self.assertRegex(action, r"@[0-9a-f]{40}$")
        for module in fuzz_all.MODULES:
            self.assertIn(f"- {module}\n", self.text)

    def test_time_is_enough_for_all_tests(self):
        seconds = int(re.search(r"--seconds (\d+)", self.text).group(1))
        minutes = int(re.search(r"timeout-minutes: (\d+)", self.text).group(1))
        for module in fuzz_all.MODULES:
            count = len(fuzz_all.find_targets(ROOT, [module]))
            # 20 seconds a test for the build, and a quarter in reserve for new tests.
            self.assertLess(count * (seconds + 20) * 1.25, minutes * 60, f"{module}: raise timeout-minutes")


if __name__ == "__main__":
    unittest.main()
