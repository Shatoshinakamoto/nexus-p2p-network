#!/usr/bin/env python3
"""Tests for scripts/sast_gate.py (the SAST baseline gate). Standard library only.

Covers: which severities count, fingerprints that ignore line moves but not line edits, the baseline's required
fields, refusal of findings outside the repository (CWE-22), scans that are incomplete or empty (CWE-754: they must
never pass), what is printed (CWE-532, CWE-117), and exit codes.
Run: python3 -I scripts/test_sast_gate.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parent / "sast_gate.py"


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "a.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        p = self.root / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def bandit(self, sev="HIGH", conf="HIGH", file="pkg/a.py", line=2, **parts):
        """A complete Bandit report with one finding; ``parts`` replaces whole parts of it (None removes one)."""
        rep = {"errors": [], "metrics": {"_totals": {"loc": 2}},
               "results": [{"issue_severity": sev, "issue_confidence": conf, "test_id": "B605", "filename": file,
                            "line_number": line}]}
        return self.changed("bandit.json", rep, parts)

    def gosec(self, **parts):
        """A complete gosec report without findings, as version 2.31.0 writes it; ``parts`` as above, _ for a space."""
        rep = {"Golang errors": {}, "Issues": [], "Stats": {"files": 3, "lines": 90, "nosec": 0, "found": 0},
               "GosecVersion": "dev"}
        return self.changed("gosec.json", rep, {k.replace("_", " "): v for k, v in parts.items()})

    def semgrep(self, **parts):
        """A complete Semgrep report without findings; ``parts`` as above."""
        return self.changed("semgrep.json", {"results": [], "errors": [], "paths": {"scanned": ["pkg/a.py"]}}, parts)

    def changed(self, name, rep, parts):
        rep.update(parts)
        return self.write(name, {k: v for k, v in rep.items() if v is not None})

    def check(self, option, report, want, base="none.json"):
        """Runs ``check`` for one report, expects the exit code ``want`` and returns the output."""
        rc, out = self.gate("check", option, report, "--baseline", str(self.root / base))
        self.assertEqual(rc, want, out)
        return out

    def gate(self, *args):
        p = subprocess.run([sys.executable, "-I", str(GATE), *args, "--root", str(self.root)],
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def test_new_high_finding_fails_and_baseline_accepts_it(self):
        rep = self.bandit()
        rc, out = self.gate("check", "--bandit", rep, "--baseline", str(self.root / "none.json"))
        self.assertEqual(rc, 1, out)
        self.assertIn("NEW bandit B605 pkg/a.py:2", out)
        rc, out = self.gate("baseline", "--bandit", rep, "--reason", "fixed argv", "--by", "test", "--date", "2026-11-12")
        self.assertEqual(rc, 0, out)
        base = self.write("base.json", {"entries": json.loads(out)})
        rc, out = self.gate("check", "--bandit", rep, "--baseline", base)
        self.assertEqual(rc, 0, out)

    def test_low_and_medium_do_not_gate(self):
        for sev, conf in (("MEDIUM", "HIGH"), ("HIGH", "LOW"), ("LOW", "HIGH")):
            rc, out = self.gate("check", "--bandit", self.bandit(sev, conf), "--baseline", str(self.root / "none.json"))
            self.assertEqual(rc, 0, (sev, conf, out))

    def test_line_move_keeps_fingerprint_but_edit_does_not(self):
        rep = self.bandit()
        _, out = self.gate("baseline", "--bandit", rep, "--reason", "r", "--by", "t", "--date", "2026-11-12")
        base = self.write("base.json", {"entries": json.loads(out)})
        (self.root / "pkg" / "a.py").write_text("import os\n\n\nos.system(cmd)\n", encoding="utf-8")
        rc, out = self.gate("check", "--bandit", self.bandit(line=4), "--baseline", base)
        self.assertEqual(rc, 0, out)  # moved, same text
        (self.root / "pkg" / "a.py").write_text("import os\n\n\nos.system(cmd + user)\n", encoding="utf-8")
        rc, out = self.gate("check", "--bandit", self.bandit(line=4), "--baseline", base)
        self.assertEqual(rc, 1, out)  # edited: needs a fresh review

    def test_baseline_entry_without_reason_is_refused(self):
        base = self.write("base.json", {"entries": [{"tool": "bandit", "rule": "B605", "file": "pkg/a.py",
                                                     "line_sha256": "x", "reviewed_by": "t", "date": "d"}]})
        rc, out = self.gate("check", "--bandit", self.bandit(), "--baseline", base)
        self.assertEqual(rc, 2, out)

    def test_findings_outside_the_repository_stop_the_gate(self):
        # A scan of another checkout must not read as "nothing found here", whatever the severity of its findings.
        outside = Path(self.tmp.name + "-other")
        for file in ("../../etc/passwd", str(outside / "pkg" / "a.py"), "pkg/gone.py", "pkg", "", None):
            for sev in ("HIGH", "LOW"):
                out = self.check("--bandit", self.bandit(sev=sev, file=file, line=1), 2)
                self.assertIn("not in this repository", out)
                self.assertNotIn("passwd", out)
                self.assertNotIn("-other", out)
        issue = {"severity": "LOW", "confidence": "LOW", "rule_id": "G104", "file": "/nowhere/x.go", "line": "2"}
        self.assertIn("not in this repository", self.check("--gosec", self.gosec(Issues=[issue]), 2))
        result = {"check_id": "x.y", "path": "/nowhere/x.go", "start": {"line": 2}, "extra": {"severity": "INFO"}}
        self.assertIn("not in this repository", self.check("--semgrep", self.semgrep(results=[result]), 2))

    def test_gosec_and_semgrep_shapes(self):
        g = self.gosec(Issues=[{"severity": "HIGH", "confidence": "MEDIUM", "rule_id": "G204",
                                "file": str(self.root / "pkg" / "a.py"), "line": "2"}])
        s = self.semgrep(results=[{"check_id": "x.y", "path": "pkg/a.py", "start": {"line": 2},
                                   "extra": {"severity": "ERROR"}},
                                  {"check_id": "x.z", "path": "pkg/a.py", "start": {"line": 2},
                                   "extra": {"severity": "WARNING"}}])
        rc, out = self.gate("check", "--gosec", g, "--semgrep", s, "--baseline", str(self.root / "none.json"))
        self.assertEqual(rc, 1, out)
        self.assertIn("high-severity findings: 2", out)

    def test_a_place_named_by_several_reports_counts_once(self):
        # gosec runs once per target system; a file that is built for all of them is in every report.
        def issue(name, line):
            return {"severity": "HIGH", "confidence": "HIGH", "rule_id": "G115", "file": str(self.root / "pkg" / name),
                    "line": line}
        (self.root / "pkg" / "b_windows.go").write_text("a := uint32(n)\n", encoding="utf-8")
        linux = self.write("linux.json", {"Golang errors": {}, "Stats": {"files": 1}, "Issues": [issue("a.py", "2")]})
        windows = self.write("windows.json", {"Golang errors": {}, "Stats": {"files": 2}, "Issues": [
            issue("b_windows.go", "1"), issue("b_windows.go", "1"), issue("a.py", "2"), issue("a.py", "1")]})
        rc, out = self.gate("check", "--gosec", linux, "--gosec", windows, "--baseline", str(self.root / "none.json"))
        self.assertEqual(rc, 1, out)
        self.assertIn("high-severity findings: 3 ", out)
        self.assertEqual([line.split(" (")[0] for line in out.splitlines() if line.startswith("NEW")],
                         ["NEW gosec G115 pkg/a.py:1", "NEW gosec G115 pkg/a.py:2", "NEW gosec G115 pkg/b_windows.go:1"])

    def test_complete_reports_without_findings_pass(self):
        self.check("--gosec", self.gosec(), 0)
        self.check("--semgrep", self.semgrep(), 0)
        self.check("--bandit", self.bandit(results=[]), 0)

    def test_gosec_load_errors_stop_the_gate(self):
        # The case that went unnoticed until 2026-12-22: no finding, and a list of what gosec could not load.
        text = 'undefined: token "s3cr3t"'
        inside = str(self.root / "pkg" / "a.py")
        out = self.check("--gosec", self.gosec(Golang_errors={
            "": [{"line": 0, "column": 0, "error": text}],
            inside: [{"line": n, "column": 1, "error": text} for n in (2, 5)],
            "/usr/lib/go/x.go": [{"line": 7, "column": 1, "error": text}]}), 2)
        self.assertIn("gosec could not read all of the code", out)
        self.assertIn("pkg/a.py:2, pkg/a.py:5", out)
        self.assertNotIn("s3cr3t", out)  # the text can quote source code
        self.assertNotIn("/usr/lib/go", out)
        self.assertNotIn(self.tmp.name + "/pkg", out)
        # Many errors: the first places by name, the others as a number. An entry without details counts too.
        many = {inside: [{"line": n, "column": 1, "error": text} for n in range(1, 13)]}
        self.assertIn("and 7 more", self.check("--gosec", self.gosec(Golang_errors=many), 2))
        self.check("--gosec", self.gosec(Golang_errors={inside: []}), 2)
        # One incomplete module is enough, also beside a complete one.
        good = self.write("good.json", {"Golang errors": {}, "Issues": [], "Stats": {"files": 1}})
        rc, _ = self.gate("check", "--gosec", good, "--gosec", self.gosec(Golang_errors=many))
        self.assertEqual(rc, 2)

    def test_scans_that_read_nothing_stop_the_gate(self):
        for files in (0, -1, None, "3", True):
            self.assertIn("read no file", self.check("--gosec", self.gosec(Stats={"files": files}), 2))
        for loc in (0, None, "2", True):
            self.assertIn("read no line", self.check("--bandit", self.bandit(metrics={"_totals": {"loc": loc}}), 2))
        self.assertIn("read no file", self.check("--semgrep", self.semgrep(paths={"scanned": []}), 2))

    def test_reports_without_an_expected_part_stop_the_gate(self):
        for part in ("Golang_errors", "Stats", "Issues"):
            for value in (None, "x"):
                self.assertIn("part as this gate expects it", self.check("--gosec", self.gosec(**{part: value}), 2))
        for part in ("errors", "metrics", "results"):
            for value in (None, "x"):
                self.assertIn("part as this gate expects it", self.check("--bandit", self.bandit(**{part: value}), 2))
        for part in ("errors", "paths", "results"):
            for value in (None, "x"):
                self.assertIn("part as this gate expects it", self.check("--semgrep", self.semgrep(**{part: value}), 2))
        # The report of another scanner, and findings that are not objects.
        self.check("--gosec", self.bandit(), 2)
        self.check("--bandit", self.semgrep(), 2)
        self.check("--semgrep", self.gosec(), 2)
        self.check("--gosec", self.gosec(Issues=["x"]), 2)
        self.check("--bandit", self.bandit(results=["x"]), 2)
        self.check("--semgrep", self.semgrep(results=[{"path": "pkg/a.py"}]), 2)

    def test_bandit_skipped_files_stop_the_gate(self):
        out = self.check("--bandit", self.bandit(errors=[{"filename": "pkg/a.py", "reason": "syntax error s3cr3t"}]), 2)
        self.assertIn("Bandit could not read all of the code", out)
        self.assertIn("pkg/a.py", out)
        self.assertNotIn("s3cr3t", out)

    def test_semgrep_places_it_could_not_check_need_a_reviewed_reason(self):
        def warn(kind, **more):
            return {"code": 2, "level": "warn", "type": kind, "message": "s3cr3t", "path": "pkg/a.py", **more}
        rep = self.semgrep(errors=[warn("Timeout", rule_id="a.b"), warn("Other syntax error")])
        out = self.check("--semgrep", rep, 1)
        self.assertIn("NEW semgrep not-checked:Timeout:a.b pkg/a.py", out)
        self.assertIn("NEW semgrep not-checked:Other syntax error pkg/a.py", out)
        self.assertNotIn("s3cr3t", out)
        _, entries = self.gate("baseline", "--semgrep", rep, "--reason", "read by hand", "--by", "t", "--date", "2026-12-22")
        self.write("base.json", {"entries": json.loads(entries)})
        self.check("--semgrep", rep, 0, "base.json")
        # The entry is for that kind and rule in that file only.
        self.check("--semgrep", self.semgrep(errors=[warn("Timeout", rule_id="a.c")]), 1, "base.json")
        self.check("--semgrep", self.semgrep(errors=[warn("Out of memory")]), 1, "base.json")
        # A few skipped characters are only mentioned; a failed scan stops the gate.
        spans = ["PartialParsing", [{"path": "pkg/a.py", "start": {"line": 1}, "end": {"line": 1}}]]
        out = self.check("--semgrep", self.semgrep(errors=[warn(spans)]), 0)
        self.assertIn("note: Semgrep could not parse a part of 1 file(s) and read the rest: pkg/a.py", out)
        self.check("--semgrep", self.semgrep(errors=[dict(warn("Fatal error"), level="error")]), 2)
        self.check("--semgrep", self.semgrep(errors=["x"]), 2)

    def test_report_text_cannot_start_a_log_line(self):
        # GitHub Actions reads "::command::" at the start of a log line (CWE-117).
        rule = "x\n::add-mask::a"
        out = self.check("--semgrep", self.semgrep(results=[{"check_id": rule, "path": "pkg/a.py", "start": {"line": 2},
                                                             "extra": {"severity": "ERROR"}}]), 1)
        self.assertFalse([line for line in out.splitlines() if line.startswith("::")], out)
        out = self.check("--semgrep", self.semgrep(errors=[{"level": "warn", "type": rule, "path": "pkg/a.py"}]), 1)
        self.assertIn("not-checked:unknown", out)

    def test_bad_report_exits_2(self):
        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        rc, _ = self.gate("check", "--bandit", str(bad))
        self.assertEqual(rc, 2)
        rc, _ = self.gate("check")
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
