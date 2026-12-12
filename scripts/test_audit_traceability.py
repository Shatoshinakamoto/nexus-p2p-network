#!/usr/bin/env python3
"""Tests for scripts/audit_traceability.py (PRC-E-25): missing paths, symbols, HistoryTest verdicts, escapes.

Security focus: a cited path must never be read outside the repo root (CWE-22); output must not escape the root.
Standard library only.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_traceability as A  # noqa: E402

HEAD = "| ID | Req | Owner | Status | Evidence |\n|---|---|---|---|---|\n"


class T(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = Path(self._t.name)
        (self.root / "docs").mkdir()
        (self.root / "src").mkdir()
        (self.root / "src" / "a.go").write_text("package a\nfunc TestFoo() {}\nfunc Barz() {}\n")
        (self.root / "src" / "t.py").write_text("def test_ok():\n    pass\n")
        (self.root / "docs" / "x.md").write_text("x\n")

    def tearDown(self):
        self._t.cleanup()

    def run_audit(self, rows):
        m = self.root / "docs" / "M.md"
        m.write_text(HEAD + "\n".join(rows) + "\n")
        return A.audit(self.root, m)

    def kinds(self, r):
        return sorted((b["row"], b["kind"]) for b in r["broken"])

    def test_good_references_pass(self):
        r = self.run_audit(["| R-001 | q | A | ok | `src/a.go:2` `a.go` [d](x.md#h) `TestFoo` `Barz()` `test_ok` |"])
        self.assertEqual(r["broken"], [])
        self.assertEqual(r["rows"][0][1], 6)

    def test_missing_path_link_and_symbol(self):
        r = self.run_audit(["| R-002 | q | A | ok | `src/nope.go` [d](nope.md) `TestGone` `Gone()` |"])
        self.assertEqual(self.kinds(r), [("R-002", "missing")] * 2 + [("R-002", "symbol")] * 2)

    def test_line_beyond_eof(self):
        r = self.run_audit(["| R-003 | q | A | ok | `src/a.go:99` |"])
        self.assertEqual(self.kinds(r), [("R-003", "line")])

    def test_suffix_and_bare_name_match(self):
        r = self.run_audit(["| R-004 | q | A | ok | `src/t.py` `t.py` `a.go:3` |"])
        self.assertEqual(r["broken"], [])

    def test_removed_history_is_not_broken(self):
        r = self.run_audit(["| R-005 | q | A | ok | The legacy `gateway/old.go` was removed. |"])
        self.assertEqual(r["broken"], [])

    def test_history_run_verdicts(self):
        base = self.root / "HistoryTest" / "runs"
        for name, verdict in (("good", "pass"), ("bad", "fail")):
            (base / name).mkdir(parents=True)
            (base / name / "manifest.json").write_text(json.dumps({"run": {"verdict": verdict}}))
        (base / "nomanifest").mkdir()
        r = self.run_audit(["| R-006 | q | A | ok | [a](../HistoryTest/runs/good/RUN.md) [b](../HistoryTest/runs/bad/RUN.md) "
                            "`HistoryTest/runs/nomanifest` `HistoryTest/runs/absent` |"])
        # the links also check the file RUN.md, which these folders lack: only the verdict kinds matter here
        kinds = {b["kind"] for b in r["broken"]}
        self.assertTrue({"verdict", "no-manifest", "missing"} <= kinds)
        self.assertFalse(any("good" in b["detail"] and b["kind"] == "verdict" for b in r["broken"]))

    def test_escape_is_refused_not_read(self):
        outside = self.root.parent / "outside-secret.md"
        r = self.run_audit(["| R-007 | q | A | ok | `../../outside-secret.md` [x](../../outside-secret.md) |"])
        self.assertFalse(outside.exists())
        self.assertTrue(all(b["kind"] == "escape" for b in r["broken"]) and len(r["broken"]) == 1)

    def test_non_references_skipped(self):
        r = self.run_audit(["| R-008 | q | A | ok | `--flag` `https://x.y/z.go` `a*b.go` `GATEWAY_KEY` `{a}.go` [w](https://e.com/x) |"])
        self.assertEqual(r["rows"][0][1], 0)
        self.assertEqual(r["broken"], [])

    def test_only_r_rows_counted(self):
        r = self.run_audit(["| not a row | `src/zzz.go` |", "| R-009 | q | A | ok | none |"])
        self.assertEqual([x[0] for x in r["rows"]], ["R-009"])

    def test_cli_check_and_out_inside_root(self):
        m = self.root / "docs" / "M.md"
        m.write_text(HEAD + "| R-010 | q | A | ok | `src/nope.go` |\n")
        out = self.root / "docs" / "audits" / "r.md"
        self.assertEqual(A.main(["--root", str(self.root), "--matrix", str(m), "--out", str(out)]), 0)
        self.assertIn("R-010", out.read_text())
        self.assertEqual(A.main(["--root", str(self.root), "--matrix", str(m), "--out", str(out), "--check"]), 1)
        self.assertEqual(A.main(["--root", str(self.root), "--matrix", str(m), "--out", str(self.root.parent / "o.md")]), 2)

    def test_test_name_must_be_in_the_cited_file(self):
        # PRC-H-07: `path::name` needs the name inside that file; the same name elsewhere in the repo is not enough.
        (self.root / "src" / "other.go").write_text("package a\nfunc TestElsewhere() {}\n")
        r = self.run_audit(["| R-008 | q | A | ok | `src/a.go::TestFoo` `src/t.py::test_ok` |"])
        self.assertEqual(r["broken"], [])
        self.assertEqual(r["rows"][0][1], 2)
        r = self.run_audit(["| R-009 | q | A | ok | `src/a.go::TestElsewhere` `src/gone.go::TestFoo` `src/a.go::Test` |"])
        self.assertEqual(self.kinds(r), [("R-009", "missing"), ("R-009", "test-name"), ("R-009", "test-name")])

    def test_test_name_escape_and_whole_word(self):
        r = self.run_audit(["| R-010 | q | A | ok | `../../x.go::TestFoo` `src/a.go::Barz2` |"])
        self.assertEqual(self.kinds(r), [("R-010", "escape"), ("R-010", "test-name")])

    def test_invalid_run_verdict_is_flagged(self):
        d = self.root / "HistoryTest" / "runs" / "inv"
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps({"run": {"verdict": "invalid"}}))
        r = self.run_audit(["| R-011 | q | A | ok | `HistoryTest/runs/inv` |"])
        self.assertEqual(self.kinds(r), [("R-011", "verdict")])

    def test_unreadable_matrix_exit_2(self):
        self.assertEqual(A.main(["--root", str(self.root), "--matrix", str(self.root / "none.md")]), 2)


if __name__ == "__main__":
    unittest.main()
