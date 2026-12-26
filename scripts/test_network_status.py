#!/usr/bin/env python3
"""Tests of scripts/network_status.py (OMS-N4).

Covers: the counts and the day span, the same bytes for the same input, hostile text from the index and the status
answer (CWE-94, CWE-1236, CWE-200, CWE-20), refused arguments, and how the renderer is started (CWE-78). A small stand-in
program plays nexus-sheet, so no other repository is needed. Standard library only; works in a temporary folder.

Run: python3 -I scripts/test_network_status.py
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("network_status", Path(__file__).with_name("network_status.py"))
ns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ns)

HEAD = "run_id,date_utc,area,commit,branch_or_pr,machine,verdict,passed,failed,skipped,summary\n"
D1, D2 = date(2026, 12, 1), date(2026, 12, 3)


def index(*rows):
    return HEAD + "".join(f"r,{when}T10:00:00Z,{area},c,,m,{verdict},,,,s\n" for when, area, verdict in rows)


GOOD = index(("2026-11-30", "gateway", "pass"), ("2026-12-01", "gateway", "pass"), ("2026-12-01", "gateway", "fail"),
             ("2026-12-03", "node", "invalid"), ("2026-12-04", "gateway", "pass"), ("bad", "x", "pass"), ("2026-12-01", "x", "?"))


def run(*args):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        try:
            code = ns.main(list(args))
        except SystemExit as e:
            code = e.code
    return code, err.getvalue()


class Sheet(unittest.TestCase):
    def test_counts_only_the_span(self):
        days, areas = ns.tally(GOOD, D1, D2)
        self.assertEqual(days, [("2026-12-01", 1, 0, 1, 0), ("2026-12-03", 0, 0, 0, 1)])
        self.assertEqual(areas, [("gateway", 1, 0, 1, 0), ("node", 0, 0, 0, 1)])

    def test_same_input_same_bytes(self):
        a = ns.build(GOOD, D1, D2, None)
        self.assertEqual(a, ns.build(GOOD, D1, D2, None))
        self.assertEqual(ns.span_of(a), (D1, D2))
        self.assertIn("| 2026-12-01 | 1 | 0 | 1 | 0 | * | * |", a)

    def test_many_areas_are_summed(self):
        _, areas = ns.tally(index(*[("2026-12-01", f"a{i:02}", "pass") for i in range(20)]), D1, D2)
        self.assertEqual(len(areas), ns.TOP_AREAS + 1)
        self.assertEqual(areas[-1], ("5 smaller areas", 5, 0, 0, 0))

    def test_hostile_area_never_becomes_a_formula(self):
        for bad in ("=1+1", "a|b", "*", "`x`", "a\\", "<script>", "@x", "x" * 65, "é", ""):
            self.assertEqual(ns.cell(bad), "other")
        text = ns.build(index(("2026-12-01", "=Days.Runs.sum()", "pass")), D1, D2, None)
        self.assertNotIn("=Days", text)

    def test_no_runs_is_refused(self):
        with self.assertRaises(ns.BadInput):
            ns.build(HEAD, D1, D2, None)

    def test_status_takes_names_and_counts_only(self):
        answer = json.dumps({"admin": "secret-key", "clusters": [
            {"name": "edge", "nodes_total": 3, "nodes_online": 2, "endpoint": "http://10.1.2.3"}, {"name": "=x|", "nodes_total": 1, "nodes_online": 0}]})
        text = ns.build(GOOD, D1, D2, answer)
        self.assertIn("| edge | 3 | 2 |", text)
        self.assertIn("| other | 1 | 0 |", text)
        self.assertNotIn("secret-key", text)
        self.assertNotIn("10.1.2.3", text)

    def test_bad_status_is_refused(self):
        for bad in ("nope", "[]", "{}", '{"clusters": 3}', '{"clusters": [3]}', '{"clusters": [{"name": "a", "nodes_total": -1, "nodes_online": 0}]}',
                    '{"clusters": [{"name": "a", "nodes_total": 1.5, "nodes_online": 0}]}', '{"clusters": [{"name": "a", "nodes_total": true, "nodes_online": 0}]}'):
            with self.subTest(bad), self.assertRaises(ns.BadInput):
                ns.build(GOOD, D1, D2, bad)


class Commands(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("INDEX", "SHEET", "TEMPLATE", "PAGE"):
            self.enterContext(mock.patch.object(ns, name, self.dir / name))
        ns.INDEX.write_text(GOOD, encoding="utf-8")

    def fake(self, body):
        p = self.dir / "nexus-sheet"
        p.write_text(f"#!{sys.executable} -I\nimport os, sys\n{body}\n", encoding="utf-8")
        p.chmod(0o700)
        return str(p)

    def test_sheet_then_check(self):
        self.assertEqual(run("sheet", "--since", "2026-12-01", "--until", "2026-12-03", "--out", str(ns.SHEET))[0], 0)
        self.assertEqual(run("check")[0], 0)
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.startswith(".")], [])
        ns.INDEX.write_text(GOOD + "r,2026-12-02T01:00:00Z,node,c,,m,fail,,,,s\n", encoding="utf-8")
        code, err = run("check")
        self.assertEqual(code, 1)
        self.assertIn("run `sheet` again", err)

    def test_bad_arguments(self):
        for args in (["sheet"], ["sheet", "--since", "2026-13-01", "--until", "2026-12-03"], ["sheet", "--since", "2026-12-03", "--until", "2026-12-01"],
                     ["sheet", "--since", "2026-01-01", "--until", "2026-12-01"], ["render", "--sheet-bin", "nexus-sheet", "--now", "2026-12-26"],
                     ["render", "--sheet-bin", "/no/such/program", "--now", "2026-12-26"], ["check"]):
            with self.subTest(args):
                self.assertEqual(run(*args)[0], 2)

    @unittest.skipIf(os.name == "nt", "the stand-in program is a script with a #! line")
    def test_renderer_gets_plain_arguments_and_no_environment(self):
        log = self.dir / "log"
        program = self.fake(f'open({str(log)!r}, "w").write(__import__("json").dumps([sys.argv[1:], [k for k in os.environ if "SECRET" in k]]))')
        with mock.patch.dict(os.environ, {"MY_SECRET": "x"}):
            self.assertEqual(run("render", "--sheet-bin", program, "--now", "2026-12-26")[0], 0)
        argv, leaked = json.loads(log.read_text())
        self.assertEqual(argv, ["render", str(ns.TEMPLATE), "--now", "2026-12-26", "--out", str(ns.PAGE)])
        self.assertEqual(leaked, [])

    @unittest.skipIf(os.name == "nt", "the stand-in program is a script with a #! line")
    def test_refusal_and_stale_page(self):
        self.assertEqual(run("render", "--sheet-bin", self.fake("sys.exit(2)"), "--now", "2026-12-26")[0], 1)
        run("sheet", "--since", "2026-12-01", "--until", "2026-12-03", "--out", str(ns.SHEET))
        ns.PAGE.write_text("Report date: 2026-12-26.", encoding="utf-8")
        self.assertEqual(run("check", "--sheet-bin", self.fake("sys.exit('--check' not in sys.argv)"))[0], 0)
        self.assertEqual(run("check", "--sheet-bin", self.fake("sys.exit(1)"))[0], 1)


if __name__ == "__main__":
    unittest.main()
