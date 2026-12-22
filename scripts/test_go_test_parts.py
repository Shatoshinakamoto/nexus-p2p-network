"""Tests for scripts/go_test_parts.py: a part that crashed or lost a test must never count as passed (NIST SSDF PW.8).

A tiny Go module is written to a private temporary folder and run for real, so the Go toolchain has to be on PATH; without
it those cases are skipped. No network: the module uses the Go standard library only.
"""
import argparse
import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import go_test_parts as gp  # noqa: E402

GOOD = 'func TestA(t *testing.T) {}\nfunc TestB(t *testing.T) { t.Skip("not here") }\nfunc TestC(t *testing.T) {}\n'
BAD = 'func TestBad(t *testing.T) {\n\tt.Run("case", func(t *testing.T) { t.Error("wrong number") })\n}\n'
EXIT = 'func TestExit(t *testing.T) { os.Exit(0) }\n'


class Pure(unittest.TestCase):
    def test_split_gives_every_test_once(self):
        names = [f"Test{i}" for i in range(11)]
        for parts in (1, 3, 11, 16):
            chunks = gp.split(names, parts)
            self.assertEqual(sorted(sum(chunks, [])), sorted(names))
            self.assertLessEqual(max(map(len, chunks)) - min(map(len, chunks)), 1)

    def test_only_the_lines_of_a_failed_test_are_shown(self):
        results, notes = gp.read_results(
            "=== RUN   TestOK\n    x_test.go:3: password in a passing test\n--- PASS: TestOK (0.00s)\n"
            "=== RUN   TestNo\n2026/12/22 a log line of the program\n    x_test.go:9: got 1\n--- FAIL: TestNo (0.10s)\nFAIL\n")
        self.assertEqual(results, {"TestOK": "PASS", "TestNo": "FAIL"})
        self.assertEqual(notes, ["--- FAIL: TestNo (0.10s)", "    x_test.go:9: got 1"])

    def test_arguments_that_are_not_a_package_or_leave_the_repository(self):
        for bad in ("-exec=sh", "./...", "../x", "/etc", "./a b", ""):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                gp.package(bad)
        for bad in ("..", "/tmp", "docs"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                gp.inside_repository(bad)


@unittest.skipUnless(shutil.which("go"), "needs the Go toolchain")
class RealRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        old = gp.ROOT
        gp.ROOT = Path(self.tmp.name).resolve()
        self.addCleanup(setattr, gp, "ROOT", old)

    def run_with(self, tests, *args):
        (gp.ROOT / "m").mkdir()
        (gp.ROOT / "m/go.mod").write_text("module example.org/m\n\ngo 1.21\n", encoding="utf-8")
        imports = 'import (\n\t"os"\n\t"testing"\n)\n\nvar _ = os.Exit\n\n'
        (gp.ROOT / "m/m_test.go").write_text("package m\n\n" + imports + tests, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = gp.main(["--module", "m", "--package", ".", "--parts", "2", *args])
        return code, out.getvalue()

    def test_all_good(self):
        code, out = self.run_with(GOOD)
        self.assertEqual(code, 0, out)
        self.assertIn("ok: .: 3 tests, passed 2, failed 0, skipped 1, 2 parts", out)

    def test_a_failure_is_named(self):
        code, out = self.run_with(GOOD + BAD)
        self.assertEqual(code, 1, out)
        self.assertIn("--- FAIL: TestBad", out)
        self.assertIn("wrong number", out)

    def test_a_part_that_ends_early_with_exit_code_0_fails(self):
        code, out = self.run_with(EXIT + GOOD)
        self.assertEqual(code, 1, out)
        self.assertIn("without a result", out)

    def test_nothing_matches_or_nothing_builds(self):
        code, out = self.run_with(GOOD, "--run", "NoSuchTest")
        self.assertEqual((code, "no test matches" in out), (1, True), out)

    def test_code_that_does_not_build(self):
        code, out = self.run_with("func TestX(t *testing.T) { undefined() }\n")
        self.assertEqual((code, "did not build" in out), (1, True), out)


if __name__ == "__main__":
    unittest.main()
