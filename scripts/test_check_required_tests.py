#!/usr/bin/env python3
"""Tests for scripts/check_required_tests.py (PRC-E-09): skipped, missing, failed, hostile and empty input.

Security focus: fail closed (CWE-754): missing, skipped, unrecognised or malformed input must never pass; XML with
DOCTYPE is refused (CWE-611); oversize input is refused (CWE-400). Standard library only.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_required_tests as G  # noqa: E402

JUNIT = """<testsuites><testsuite>
<testcase classname="a.B" name="test_ok"/>
<testcase classname="a.B" name="test_skip"><skipped message="x"/></testcase>
<testcase classname="a.B" name="test_bad"><failure message="x"/></testcase>
</testsuite></testsuites>"""


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def w(self, name, text):
        p = self.d / name
        p.write_text(text, encoding="utf-8")
        return p

    def run_gate(self, required, *reports, extra=()):
        req = self.w("req.txt", required)
        argv = ["--required", str(req)]
        for r in reports:
            argv += ["--report", str(r)]
        return G.main(argv + list(extra))


class Gate(Base):
    def test_all_required_pass(self):
        r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}, {"name": "t2", "status": "pass"}]}))
        self.assertEqual(self.run_gate("t1\nt2\n", r), 0)

    def test_skipped_required_fails(self):
        r = self.w("r.xml", JUNIT)
        self.assertEqual(self.run_gate("a.B.test_skip\n", r), 1)

    def test_not_found_required_fails(self):
        r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}]}))
        self.assertEqual(self.run_gate("t1\nrenamed_away\n", r), 1)

    def test_failed_required_fails(self):
        r = self.w("r.xml", JUNIT)
        self.assertEqual(self.run_gate("a.B.test_bad\n", r), 1)

    def test_skip_of_a_test_not_required_is_fine(self):
        r = self.w("r.xml", JUNIT)
        self.assertEqual(self.run_gate("a.B.test_ok\n", r), 0)

    def test_pattern_matches_and_one_skip_among_matches_fails(self):
        r = self.w("r.xml", JUNIT)
        self.assertEqual(self.run_gate("a.B.*\n", r), 1)

    def test_comments_and_blank_lines_ignored(self):
        r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}]}))
        self.assertEqual(self.run_gate("# header\n\nt1  # why\n", r), 0)

    def test_worst_status_wins_so_a_retry_cannot_hide_a_failure(self):
        r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "fail"}, {"name": "t1", "status": "pass"}]}))
        self.assertEqual(self.run_gate("t1\n", r), 1)

    def test_unknown_status_word_is_a_failure(self):
        r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "flaky"}]}))
        self.assertEqual(self.run_gate("t1\n", r), 1)

    def test_multiple_reports_are_merged(self):
        a = self.w("a.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}]}))
        b = self.w("b.json", json.dumps({"tests": [{"name": "t2", "status": "pass"}]}))
        self.assertEqual(self.run_gate("t1\nt2\n", a, b), 0)



class PlatformTags(Base):
    """`[windows] pattern` lines: required on that OS only; unknown tags fail closed (CWE-754)."""

    def setUp(self):
        super().setUp()
        self.r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}]}))

    def test_windows_line_ignored_on_linux(self):
        self.assertEqual(self.run_gate("t1\n[windows] TestWinOnly\n", self.r, extra=("--platform", "linux")), 0)

    def test_windows_line_required_on_windows(self):
        self.assertEqual(self.run_gate("t1\n[windows] TestWinOnly\n", self.r, extra=("--platform", "windows")), 1)

    def test_tagged_line_that_passes_on_its_platform(self):
        self.assertEqual(self.run_gate("[windows] t1\n", self.r, extra=("--platform", "windows")), 0)

    def test_unknown_tag_is_exit_2(self):
        self.assertEqual(self.run_gate("t1\n[windos] TestWinOnly\n", self.r, extra=("--platform", "linux")), 2)

    def test_unclosed_or_empty_tag_is_exit_2(self):
        self.assertEqual(self.run_gate("t1\n[windows TestWinOnly\n", self.r, extra=("--platform", "linux")), 2)
        self.assertEqual(self.run_gate("t1\n[windows]\n", self.r, extra=("--platform", "linux")), 2)

    def test_only_other_platform_lines_is_exit_2(self):
        # SECURITY: a list with nothing required here must not pass vacuously.
        self.assertEqual(self.run_gate("[windows] TestWinOnly\n", self.r, extra=("--platform", "linux")), 2)

    def test_repo_required_list_parses_on_every_platform(self):
        req = Path(__file__).resolve().parent / "required-tests.txt"
        for plat in G.PLATFORMS:
            for elevated in (False, True):
                self.assertTrue(G.load_required(req, plat, elevated), plat)

    def test_unelevated_line_required_on_an_unelevated_windows_run(self):
        text = "t1\n[windows-unelevated] TestStdUser\n"
        self.assertEqual(self.run_gate(text, self.r, extra=("--platform", "windows", "--elevated", "no")), 1)

    def test_unelevated_line_not_required_on_an_elevated_run(self):
        text = "t1\n[windows-unelevated] TestStdUser\n"
        self.assertEqual(self.run_gate(text, self.r, extra=("--platform", "windows", "--elevated", "yes")), 0)

    def test_unelevated_line_ignored_off_windows(self):
        text = "t1\n[windows-unelevated] TestStdUser\n"
        self.assertEqual(self.run_gate(text, self.r, extra=("--platform", "linux", "--elevated", "no")), 0)

    def test_elevation_check_off_windows_is_false(self):
        # SECURITY: only a positive Windows answer drops [windows-unelevated] lines (fails closed).
        if not sys.platform.startswith("win"):
            self.assertFalse(G.is_elevated())

    def test_bad_elevated_value_is_usage_error(self):
        with self.assertRaises(SystemExit):
            G.main(["--required", "x", "--report", "y", "--elevated", "maybe"])

class Formats(Base):
    def test_go_test_json(self):
        lines = [{"Action": "pass", "Package": "p", "Test": "TestA"}, {"Action": "skip", "Package": "p", "Test": "TestB"},
                 {"Action": "output", "Package": "p", "Test": "TestA", "Output": "x"}]
        r = self.w("go.json", "\n".join(json.dumps(x) for x in lines))
        self.assertEqual(self.run_gate("p.TestA\n", r), 0)
        self.assertEqual(self.run_gate("p.TestB\n", r), 1)

    def test_p2p_report_checks(self):
        r = self.w("p.json", json.dumps({"schema": "x", "checks": [{"name": "c1", "ok": True}, {"name": "c2", "ok": False}]}))
        self.assertEqual(self.run_gate("c1\n", r), 0)
        self.assertEqual(self.run_gate("c2\n", r), 1)

    def test_junit_names_use_classname(self):
        r = self.w("j.xml", JUNIT)
        self.assertEqual(self.run_gate("a.B.test_ok\n", r), 0)


class HistoryRuns(Base):
    def run_dir(self, **run):
        d = self.d / "run1"
        d.mkdir()
        (d / "manifest.json").write_text(json.dumps({"run": run}), encoding="utf-8")
        return d

    def gate(self, d, *extra):
        return G.main(["--required", str(self.w("req.txt", "x\n")), "--history-run", str(d), *extra])

    def test_pass_verdict_no_skips(self):
        self.assertEqual(self.gate(self.run_dir(verdict="pass", failed=0, skipped=0)), 0)

    def test_fail_or_invalid_verdict(self):
        self.assertEqual(self.gate(self.run_dir(verdict="invalid", failed=0, skipped=0)), 1)

    def test_skips_fail_unless_allowed(self):
        d = self.run_dir(verdict="pass", failed=0, skipped=2)
        self.assertEqual(self.gate(d), 1)
        self.assertEqual(self.gate(d, "--allow-history-skips"), 0)

    def test_real_repo_run_folder_parses(self):
        runs = Path(__file__).resolve().parent.parent / "HistoryTest" / "runs"
        any_run = next((p for p in sorted(runs.iterdir()) if (p / "manifest.json").is_file()), None)
        if any_run is None:
            self.fail("no HistoryTest run to parse")
        G.check_history(any_run, True)  # must not raise


class FailClosed(Base):
    def test_missing_report_is_exit_2(self):
        req = self.w("req.txt", "t1\n")
        self.assertEqual(G.main(["--required", str(req), "--report", str(self.d / "nope.json")]), 2)

    def test_empty_required_list_is_exit_2(self):
        r = self.w("r.json", json.dumps({"tests": []}))
        self.assertEqual(self.run_gate("# nothing\n", r), 2)

    def test_malformed_json_is_exit_2(self):
        r = self.w("r.json", "{not json")
        self.assertEqual(self.run_gate("t1\n", r), 2)

    def test_empty_report_is_exit_2(self):
        self.assertEqual(self.run_gate("t1\n", self.w("r.json", "   ")), 2)

    def test_xml_doctype_refused(self):
        r = self.w("r.xml", '<!DOCTYPE x [<!ENTITY a "b">]><testsuite><testcase name="t1"/></testsuite>')
        self.assertEqual(self.run_gate("t1\n", r), 2)

    def test_oversize_refused(self):
        old = G.MAX_BYTES
        G.MAX_BYTES = 10
        try:
            r = self.w("r.json", json.dumps({"tests": [{"name": "t1", "status": "pass"}]}))
            self.assertEqual(self.run_gate("t1\n", r), 2)
        finally:
            G.MAX_BYTES = old

    def test_no_input_given_is_exit_2(self):
        self.assertEqual(G.main(["--required", str(self.w("req.txt", "t1\n"))]), 2)


if __name__ == "__main__":
    unittest.main()
