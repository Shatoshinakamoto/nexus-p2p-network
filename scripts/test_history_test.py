#!/usr/bin/env python3
"""Unit tests for scripts/history_test.py (TEST TOOLING, no network, no Docker).

Covers the security rules of the HistoryTest packer: redaction of secrets and personal details (CWE-532), rules that
stay fast on long lines (CWE-1333), the gitleaks gate that refuses a run before it is stored (CWE-636), the copy
rules (symlinks CWE-59, names CWE-22, secret-looking files CWE-312, size limits CWE-400), the checksum check that
finds changed, missing and added files, the chain link between runs, the generated INDEX.csv (CWE-1236), the
invalid mark and notes (append-only), and the wrapped command (argument list, exit code recorded).
Run: python3 -I scripts/test_history_test.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("history_test.py")
SPEC = importlib.util.spec_from_file_location("history_test", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load history_test.py")
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)

# Fake secrets, assembled at run time so secret scanners do not flag this test file.
FAKE_GH = "ghp_" + "a1B2" * 8
FAKE_PEM = "-----BEGIN EC " + "PRIVATE KEY-----\nMHcCAQEEIabc\n-----END EC " + "PRIVATE KEY-----"
FAKE_B64 = "c2lnbmluZ2tleXZh" + "bHVlMDAwMQ=="
FAKE_SK = "sk_" + "live_abcdefgh1234"
FAKE_COOKIE = "abcdef" + "0123456789"


def call(*argv: str) -> tuple[int, str]:
    """Run the tool in-process; returns (exit code, stdout+stderr)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            rc = H.main(list(argv))
        except SystemExit as e:
            rc = int(e.code or 0)
    return rc, out.getvalue()


class Redaction(unittest.TestCase):
    def test_secrets_are_blanked(self) -> None:
        text = "\n".join([
            "Authorization: Bearer abc123def456ghi789",
            "GATEWAY_ADMIN_KEY=supersecretvalue99",
            '      GATEWAY_SIGNING_KEY: "%s"' % FAKE_B64,
            "x-api-key: userkeyvalue0001 node_identity_seed=seedvalue00000001",
            '{"api_key": "%s"}' % FAKE_SK,
            "token " + FAKE_GH,
            FAKE_PEM,
            "postgres://app:hunter2secret@db:5432/x",
            "Set-Cookie: session=%s; Path=/" % FAKE_COOKIE,
            "mail someone@example.org now",
            r"C:\Users\realname\Projects\x and /home/realname/x and /home/user/x",
            "node at 192.168.1.50:9000 and 10.0.0.7 and 172.20.0.3, loopback 127.0.0.1, version 1.27.3",
        ])
        clean, counts = H.redact(text, extra=["MYHOSTNAME"])
        for leaked in ("abc123def456", "supersecretvalue99", FAKE_B64[:20], "userkeyvalue0001",
                       "seedvalue00000001", FAKE_SK, FAKE_GH, "MHcCAQEEIabc",
                       "hunter2secret", FAKE_COOKIE, "someone@example.org", "realname", "192.168.1.50",
                       "10.0.0.7", "172.20.0.3"):
            self.assertNotIn(leaked, clean)
        for kept in ("/home/user/x", "GATEWAY_ADMIN_KEY=", "127.0.0.1", "1.27.3", "[REDACTED:secret]",
                     "[REDACTED:username]", "[REDACTED:private-ip]", "[REDACTED:email]"):
            self.assertIn(kept, clean)
        self.assertEqual(H.hard_hits(clean), [])
        self.assertGreaterEqual(sum(counts.values()), 12)

    def test_ordinary_text_stays(self) -> None:
        text = ("max_tokens=4096 token_count: 12 Bearer authentication is basic operations PASSWORD=true ok 5 tests "
                "key: calc.py keyboard=qwertyuiop monkey=bananas123 PUBKEY_FILE: /run/keys/gateway.pub "
                "key=description-of-things keyring=aaaaaaaaaa1111111111 port=37529 conns=1")
        clean, counts = H.redact(text)
        self.assertEqual(clean, text)
        self.assertEqual(counts, {})

    def test_key_like_values_are_blanked(self) -> None:
        """SECURITY: what the CI secret scan (gitleaks generic-api-key) would flag never reaches a stored file.

        A hash of a public key, a public key and a throwaway test key are all harmless, but once committed in an
        append-only archive they keep the full-history scan red (CWE-532, CWE-200). The values are made up here.
        """
        # Built from short pieces so this test file itself holds nothing the secret scan would flag.
        key_id = "".join(["1c4f043b", "9a8e7d6c", "5b4a3928", "1706f5e4", "d3c2b1a0"])
        pub = "0123456789abcdef" * 4
        gpg = "0123456789ABCDEF" * 2 + "01234567"
        other = "".join(["9f8e7d6c", "5b4a3928", "1706f5e4", "d3c2b1a0"]) * 2
        text = "\n".join([
            "reach portfwd kind=open outcome=ok forward=ce1f9d0ee006b40bf0732641d5b62b90 key=%s port=37529" % key_id,
            "reach portfwd kind=close reason=operator key=%s port=37529 conns=1" % key_id,
            "gateway_public_key_hex=%s" % pub,
            "GPG_KEY=%s" % gpg,
            '{"key": "%s"}' % other,
        ])
        clean, counts = H.redact(text)
        for leaked in (key_id, pub, gpg, other):
            self.assertNotIn(leaked, clean)
        self.assertEqual(counts, {"keylike": 5})
        # The same value gets the same mark, so two log lines can still be matched to one key.
        marks = [w for w in clean.split() if w.startswith("key=[REDACTED:keylike-")]
        self.assertEqual(len(marks), 2)
        self.assertEqual(marks[0], marks[1])
        self.assertIn("forward=ce1f9d0ee006b40bf0732641d5b62b90", clean)  # not a key-like name: stays
        again, counts2 = H.redact(clean)
        self.assertEqual((again, counts2), (clean, {}))

    def test_key_like_values_in_both_shapes_of_the_scanner_rule(self) -> None:
        """SECURITY: both value shapes of the gitleaks rule are blanked, and only its plain-word exception stays.

        Found on 2026-12-22 by comparing the recorder with gitleaks 8.30.1 on made-up lines: the scanner flagged
        values with `+` or `/` (base64), values of more than 150 characters and letters that end in `=`, and the
        recorder did not blank them. The values here are built from short pieces and are not keys.
        """
        b64 = "".join(["Zm9v", "YmFy", "+Q0x", "/aGk", "0Mg="])            # base64 alphabet with + and /
        long_hex = "0123456789abcdef" * 12                                 # 192 characters, over the first shape
        padded = "".join(["AbCdEfGh", "IjKlMnOp", "QrStUvWx"]) + "=="      # letters and padding, no digit
        slashed = "".join(["abcDEF+g", "hi/JKLmn", "oPQ/rsTU"])            # letters with + and /, no digit
        blob = "".join(["Qm9i", "IGFu", "ZCBB", "bGlj", "ZSBz", "YXQg"]) * 400  # 9,600 characters in one value
        text = "\n".join(["key: %s" % b64, "node key = %s;" % long_hex, 'keys="%s"' % padded, "auth, %s" % slashed,
                          "key:\n  %s" % long_hex[:40], "the key is, %s" % blob, "keys>%s`" % b64])
        clean, counts = H.redact(text)
        for leaked in (b64, long_hex, padded, slashed, long_hex[:40], blob[:64]):
            self.assertNotIn(leaked, clean)
        self.assertEqual(counts, {"keylike": 7})
        self.assertLess(len(clean), 400)  # the long values are gone, not cut
        again, counts2 = H.redact(clean)
        self.assertEqual((again, counts2), (clean, {}))
        # What the scanner lets pass stays readable: plain words, low entropy, a value that is not ended.
        for kept in ("key=description_of.the-thing", "keys: AbCdEfGhIjKlMnOpQrStUvWx", "key=aaaaaaaaaaaa1111/+++",
                     "key=%s&next=1" % long_hex[:40], "key=short1", "kind=%s" % long_hex[:40]):
            self.assertEqual(H.redact(kept), (kept, {}), kept)

    def test_key_like_pattern_is_linear_on_long_input(self) -> None:
        """SECURITY: a very long line of name characters must not hang the recorder (ReDoS, CWE-1333)."""
        import time
        started = time.monotonic()
        H.redact("key" * 16000 + " " + "a-" * 16000)
        # One value of 400,000 characters that is not ended (the second value shape has no upper bound),
        # and a long row of names and operators with nothing to blank.
        H.redact("key=" + "a1" * 200000 + "!")
        H.redact("key, key: key=" * 20000)
        # Well under a second on a slow cloud core. A pattern that backtracks without bound would not end in minutes.
        self.assertLess(time.monotonic() - started, 60)

    def test_password_and_email_rules_are_linear_and_still_blank(self) -> None:
        """SECURITY: the two bounded rules (password in a URL, e-mail) stay fast on one long line and still blank.

        Without a bound, a line of a few hundred thousand letters, dots and dashes took minutes to hours, because
        both rules read it again from every word start (ReDoS, CWE-1333, CWE-400).
        """
        import time
        started = time.monotonic()
        for piece in ("a.", "a-", "a+", "ab.c-"):
            H.redact(piece * 100000)
            H.redact(piece * 100000 + "://x")
        # Linear matching needs a few seconds at most on a slow cloud core; the unbounded rules do not end in minutes.
        self.assertLess(time.monotonic() - started, 60)
        # Bounded does not mean weaker: ordinary and over-long forms are still blanked.
        host = "@mail." + "example"
        clean, counts = H.redact("to jo.doe+x" + host + " and " + "b" * 90 + host)
        self.assertNotIn("jo.doe", clean)
        self.assertNotIn("b" * 60 + "@", clean)
        self.assertEqual(counts, {"email": 2})
        clean, _ = H.redact("s" * 60 + "://app:" + "pw" * 4 + "@db/x")
        self.assertNotIn("pwpw", clean)
        clean, counts = H.redact("postgresql+psycopg://app:" + "pw" * 4 + "@db/x")
        self.assertEqual((clean, counts), ("postgresql+psycopg://app:[REDACTED:password]@db/x", {"password": 1}))

    def test_entropy(self) -> None:
        self.assertEqual(H.entropy(""), 0.0)
        self.assertEqual(H.entropy("aaaa"), 0.0)
        self.assertAlmostEqual(H.entropy("abcd"), 2.0)

    def test_redaction_is_stable(self) -> None:
        once, _ = H.redact("X_SECRET=" + "abcdefgh1234" + " Bearer zzzz9999yyyy " + FAKE_PEM
                           + " u://a:pw12345@h/ cookie: abcd1234efgh")
        twice, counts = H.redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(counts, {})

    def test_extra_word(self) -> None:
        clean, _ = H.redact("built on MyBox-01 today", extra=["mybox-01"])
        self.assertEqual(clean, "built on [REDACTED:hostname] today")

    def test_counts_from_logs(self) -> None:
        self.assertEqual(H.count_results("Ran 13 tests in 0.1s\n\nFAILED (failures=1, errors=2, skipped=3)\n"),
                         {"passed": 7, "failed": 3, "skipped": 3, "unit": "tests"})
        self.assertEqual(H.count_results("--- PASS: TestA (0.00s)\n    --- FAIL: TestA/x (0.00s)\n--- SKIP: TestB\n"),
                         {"passed": 1, "failed": 1, "skipped": 1, "unit": "tests"})
        self.assertEqual(H.count_results("ok  \tp2p/gw\t1.2s\nFAIL\tp2p/x\t0.1s\n?   \tp2p/y\t[no test files]\n"),
                         {"passed": 1, "failed": 1, "skipped": 1, "unit": "packages"})
        self.assertIsNone(H.count_results("nothing to count here"))


class GitleaksGate(unittest.TestCase):
    """The recorder refuses a run that a secret scan would flag (stand-in scanner, no real gitleaks needed)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.log = self.base / "run.log"
        self.log.write_text("Ran 1 test in 0.1s\n\nOK\n")

    def record(self, answer) -> tuple[int, str]:
        """Record one run while the scan answers `answer`, a (state, places) pair."""
        real = H.gitleaks_new_run
        H.gitleaks_new_run = lambda folder: answer
        self.addCleanup(setattr, H, "gitleaks_new_run", real)
        return call("--dir", str(self.base / "HistoryTest"), "add", "--area", "demo", "--kind", "unit", "--verdict",
                    "pass", "--commit", "abcdef1234567", "--when", "2026-11-11T08:45:01Z", "--log", str(self.log),
                    "--title", "Demo run")

    def nothing_recorded(self) -> None:
        runs = self.base / "HistoryTest" / "runs"
        self.assertEqual(H.run_ids(str(self.base / "HistoryTest")), [])
        self.assertEqual([p.name for p in runs.iterdir()], [])  # the packing folder is gone too (CWE-377)

    def scanner(self, body: str) -> Path:
        """Put a stand-in `gitleaks` shell script first on PATH; returns an empty folder to scan."""
        if os.name == "nt":
            self.skipTest("the stand-in scanner is a POSIX shell script")
        bindir = self.base / "bin"
        bindir.mkdir()
        fake = bindir / "gitleaks"
        fake.write_text("#!/bin/sh\n"
                        'while [ $# -gt 0 ]; do case "$1" in --source) src="$2";; --report-path) rep="$2";; esac; shift; done\n'
                        + body)
        fake.chmod(0o755)
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = str(bindir) + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        folder = self.base / "packing"
        (folder / "logs").mkdir(parents=True)
        return folder

    def test_clean_scan_records_the_run(self) -> None:
        rc, out = self.record(("clean", []))
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(H.run_ids(str(self.base / "HistoryTest"))), 1)

    def test_no_scanner_records_the_run_and_says_so(self) -> None:
        rc, out = self.record(("absent", []))
        self.assertEqual(rc, 0, out)
        self.assertIn("gitleaks is not installed", out)

    def test_finding_refuses_the_run_and_leaves_nothing(self) -> None:
        rc, out = self.record(("found", ["logs/output.log:3 generic-api-key"]))
        self.assertEqual(rc, 3, out)
        self.assertIn("logs/output.log:3 generic-api-key", out)
        self.nothing_recorded()

    def test_scanner_that_fails_refuses_the_run(self) -> None:
        """SECURITY: fail closed (CWE-636): a scanner that cannot answer is not a clean scan."""
        rc, out = self.record(("failed", ["exit code 2"]))
        self.assertEqual(rc, 3, out)
        self.assertIn("gave no usable answer (exit code 2)", out)
        self.assertNotIn("would flag this run", out)  # the message does not claim a finding it did not see
        self.nothing_recorded()

    def test_unknown_answer_refuses_the_run(self) -> None:
        rc, out = self.record(("something new", []))
        self.assertEqual(rc, 3, out)
        self.nothing_recorded()

    def test_report_holds_places_not_values(self) -> None:
        """Places are returned; the matched value never is, even if the scanner wrote it down (CWE-532)."""
        folder = self.scanner('printf \'[{"File":"%s/logs/output.log","StartLine":7,"RuleID":"generic-api-key",'
                              '"Secret":"plainvalue0001","Match":"key=plainvalue0001"}]\' "$src" > "$rep"\n'
                              "exit 1\n")
        state, places = H.gitleaks_new_run(str(folder))
        self.assertEqual((state, places), ("found", ["logs/output.log:7 generic-api-key"]))
        self.assertNotIn("plainvalue0001", repr(places))

    def test_scanner_outcomes(self) -> None:
        """Each way the scanner can end maps to one state; only a clear answer counts as clean or found."""
        cases = (("exit 0\n", "clean"),
                 ("exit 2\n", "failed"),                               # its own failure
                 ("exit 1\n", "failed"),                               # says findings, wrote no report
                 ('printf "not json" > "$rep"\nexit 1\n', "failed"),   # unreadable report
                 ('printf "[]" > "$rep"\nexit 1\n', "failed"),         # report without findings
                 ('printf \'["x", 5, {"RuleID": "r1"}]\' > "$rep"\nexit 1\n', "found"),  # odd entries do not crash
                 ('printf \'[{"File":"a\\\\u001b[2Jb","StartLine":1,"RuleID":"r"}]\' > "$rep"\nexit 1\n', "found"))
        for n, (body, want) in enumerate(cases):
            with self.subTest(body=body):
                self.base = Path(self.tmp.name) / ("case%d" % n)
                self.base.mkdir()
                folder = self.scanner(body)
                state, places = H.gitleaks_new_run(str(folder))
                self.assertEqual(state, want, places)
                self.assertEqual(bool(places), want in ("found", "failed"))
                for place in places:  # SECURITY: no control character reaches the terminal or a log (CWE-117)
                    self.assertTrue(place.isprintable(), repr(place))
        self.assertEqual(places, ["a?[2Jb:1 r"])

    def test_scanner_missing_or_too_slow(self) -> None:
        folder = self.scanner("exec sleep 20\n")
        real = H.GITLEAKS_NEW_RUN_TIMEOUT_S
        H.GITLEAKS_NEW_RUN_TIMEOUT_S = 1
        self.addCleanup(setattr, H, "GITLEAKS_NEW_RUN_TIMEOUT_S", real)
        self.assertEqual(H.gitleaks_new_run(str(folder)), ("failed", ["it did not finish within 1 seconds"]))
        os.environ["PATH"] = str(self.base / "empty")  # no scanner anywhere: restored by the cleanup of scanner()
        self.assertEqual(H.gitleaks_new_run(str(folder)), ("absent", []))


class PackAndVerify(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.hist = self.base / "HistoryTest"
        self.proj = self.base / "proj"
        (self.proj / "sub").mkdir(parents=True)
        (self.proj / "calc.py").write_text("def add(a, b):\n    return a - b\n")
        (self.proj / "sub" / "notes.txt").write_text("plain\n")
        self.n = 0

    def h(self, *argv: str) -> tuple[int, str]:
        return call("--dir", str(self.hist), *argv)

    def runs(self) -> list[Path]:
        return [self.hist / "runs" / i for i in H.run_ids(str(self.hist))]

    def add(self, *more: str) -> Path:
        """Record one run with `add`; returns its folder."""
        log = self.base / "run.log"
        if not log.exists():
            log.write_text("Ran 3 tests in 0.1s\n\nOK\nADMIN_KEY=topsecretvalue1\n")
        self.n += 1
        rc, out = self.h("add", "--area", "demo", "--kind", "unit", "--verdict", "pass", "--commit", "abcdef1234567",
                         "--when", "2026-11-11T08:45:%02dZ" % self.n, "--log", str(log), "--title", "Demo run", *more)
        self.assertEqual(rc, 0, out)
        return self.runs()[-1]

    def test_add_layout_and_verify(self) -> None:
        after = self.base / "after"
        after.mkdir()
        (after / "calc.py").write_text("def add(a, b):\n    return a + b\n")
        run = self.add("--input", str(self.proj), "--output", str(after), "--what", "adds two numbers",
                       "--note", "follow-up: none", "--env", "model=none", "--env-name", "GATEWAY_ADMIN_KEY",
                       "--source-path", r"D:\ci\logs", "--passed", "3", "--failed", "0", "--skipped", "0")
        self.assertEqual(run.name, "2026-11-11_084501Z_demo_abcdef1")
        for rel in ("RUN.md", "manifest.json", "command.txt", "environment.md", "results/summary.txt", "logs/run.log",
                    "projects/input/calc.py", "projects/input/sub/notes.txt", "projects/output/calc.py",
                    "projects/diff.patch", "NOTES.md"):
            self.assertTrue((run / rel).is_file(), rel)
        doc = json.loads((run / "manifest.json").read_text())
        meta = doc["run"]
        self.assertEqual((meta["record"], meta["verdict"], meta["dirty"], meta["passed"]), ("imported", "pass", False, 3))
        self.assertIsNone(doc["previous"])
        self.assertNotIn("topsecretvalue1", (run / "logs" / "run.log").read_text())
        self.assertIn("logs/run.log", meta["redactions"])
        patch = (run / "projects" / "diff.patch").read_text()
        self.assertIn("-    return a - b", patch)
        self.assertIn("+    return a + b", patch)
        self.assertIn("--- input/sub/notes.txt", patch)  # removed in the finished project
        md = (run / "RUN.md").read_text()
        for heading in ("## What was tested and why", "## How it was run", "## Results", "## Failures and analysis",
                        "## Verdict: pass", "## How to reproduce", "## Files in this snapshot",
                        "- **Machine:** cloud container", "adds two numbers", "passed 3, failed 0, skipped 0"):
            self.assertIn(heading, md)
        env = (run / "environment.md").read_text()
        self.assertIn("**model:** none", env)
        self.assertIn("`GATEWAY_ADMIN_KEY`", env)
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)
        index = (self.hist / "INDEX.csv").read_text().splitlines()
        self.assertEqual(index[0], ",".join(H.INDEX_COLUMNS))
        self.assertTrue(index[1].startswith(run.name + ",2026-11-11T08:45:01Z,demo,abcdef1,,cloud container,pass,3,0,0,"))
        self.assertIn("(runs/%s/RUN.md)" % run.name, (self.hist / "README.md").read_text())

    def test_chain_links_runs(self) -> None:
        first, second = self.add(), self.add()
        prev = json.loads((second / "manifest.json").read_text())["previous"]
        self.assertEqual(prev["run_id"], first.name)
        self.assertEqual(prev["manifest_sha256"], H.sha256_file(str(first / "manifest.json")))
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)
        # rewriting the first run, even with a fresh manifest, breaks the link kept by the second
        (first / "logs" / "run.log").write_text("Ran 99 tests\n")
        doc = json.loads((first / "manifest.json").read_text())
        H.write_manifest(str(first), doc["run"], doc["previous"])
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("chain: the manifest of %s changed" % first.name, out)

    def test_verify_finds_changes(self) -> None:
        run = self.add("--input", str(self.proj))
        (run / "logs" / "run.log").write_text("ok 99 tests\n")
        (run / "projects" / "input" / "calc.py").unlink()
        (run / "logs" / "extra.log").write_text("x\n")
        rc, out = self.h("verify", run.name)
        self.assertEqual(rc, 1)
        for want in ("changed: logs/run.log", "missing: projects/input/calc.py", "not in the manifest: logs/extra.log"):
            self.assertIn(want, out)

    def test_verify_flags_a_secret_added_later(self) -> None:
        run = self.add()
        (run / "NOTES.md").write_text("GATEWAY_ADMIN_KEY=leakedvalue1234\n")  # even in a file outside the manifest
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("looks like a secret (secret): NOTES.md", out)

    def test_note_and_invalidate_keep_the_run(self) -> None:
        run = self.add()
        before = H.sha256_file(str(run / "manifest.json"))
        self.assertEqual(self.h("note", run.name, "--text", "see the later run; PASSWORD=hunter2hunter2")[0], 0)
        self.assertEqual(self.h("invalidate", run.name, "--reason", "ran on a stale image")[0], 0)
        self.assertEqual(self.h("invalidate", run.name, "--reason", "second reason")[0], 0)
        self.assertEqual(before, H.sha256_file(str(run / "manifest.json")))
        self.assertNotIn("hunter2hunter2", (run / "NOTES.md").read_text())
        self.assertEqual((run / "INVALID.md").read_text().count("Reason: "), 2)  # appended, not replaced
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 0, out)
        self.assertIn("(marked invalid)", out)
        row = (self.hist / "INDEX.csv").read_text().splitlines()[1]
        self.assertIn(",invalid,", row)
        self.assertIn("INVALID (ran on a stale image)", row)
        self.assertEqual(self.h("invalidate", "../x", "--reason", "r")[0], 2)

    def test_index_must_match_and_is_formula_safe(self) -> None:
        self.add("--branch-or-pr", "=cmd|' /C calc'!A0")
        text = (self.hist / "INDEX.csv").read_text()
        self.assertIn("'=cmd", text)  # SECURITY: no cell starts with a formula character (CWE-1236)
        (self.hist / "INDEX.csv").write_text(text.replace(",pass,", ",fail,"))
        rc, out = self.h("verify", "--no-gitleaks")
        self.assertEqual(rc, 1)
        self.assertIn("INDEX.csv", out)
        self.assertEqual(self.h("index")[0], 0)
        self.assertEqual(self.h("verify", "--no-gitleaks")[0], 0)

    def test_readme_text_is_kept(self) -> None:
        self.hist.mkdir()
        (self.hist / "README.md").write_text("# Title\n\nintro\n\n%s\nold\n%s\n\nfooter\n" % (H.INDEX_START, H.INDEX_END))
        run = self.add()
        text = (self.hist / "README.md").read_text()
        self.assertTrue(text.startswith("# Title\n\nintro\n"))
        self.assertTrue(text.endswith("\nfooter\n"))
        self.assertNotIn("\nold\n", text)
        self.assertIn(run.name, text)

    def test_copy_rules(self) -> None:
        (self.proj / ".env").write_text("X=1\n")
        (self.proj / "server.key").write_text("k\n")
        (self.proj / "model.gguf").write_bytes(b"GGUF")
        (self.proj / "big.bin").write_bytes(b"\x00" * (300 * 1024))
        (self.proj / ".git").mkdir()
        (self.proj / ".git" / "config").write_text("x\n")
        (self.proj / "node_modules").mkdir()
        (self.proj / "node_modules" / "x.js").write_text("x\n")
        (self.proj / "bad;name.txt").write_text("x\n")
        outside = self.base / "outside.txt"
        outside.write_text("outside the project\n")
        try:
            os.symlink(outside, self.proj / "link.txt")
            os.symlink(self.base, self.proj / "linkdir")
        except OSError:
            pass  # no symlink right (Windows without developer mode): the other rules are still checked
        run = self.add("--input", str(self.proj), "--max-file-mb", "0.25")
        stored = H.list_files(str(run / "projects" / "input"))
        self.assertEqual(stored, ["calc.py", "sub/notes.txt"])
        meta = json.loads((run / "manifest.json").read_text())["run"]
        reasons = {s["path"].split("/")[-1]: s["reason"] for s in meta["skipped_files"]}
        self.assertEqual(reasons[".env"], "secret-looking name")
        self.assertEqual(reasons["server.key"], "secret-looking name")
        self.assertEqual(reasons["bad;name.txt"], "name not allowed")
        self.assertIn("weights", reasons["model.gguf"])
        self.assertIn("limit", reasons["big.bin"])
        self.assertIn("node_modules", reasons)
        weights = next(s for s in meta["skipped_files"] if s["path"].endswith("model.gguf"))
        self.assertEqual(len(weights["sha256"]), 64)  # name, size and checksum are recorded instead of the file
        if (self.proj / "link.txt").is_symlink():
            self.assertEqual(reasons["link.txt"], "not a regular file")

    def test_long_log_keeps_head_and_tail(self) -> None:
        log = self.base / "run.log"
        log.write_text("FIRST LINE\n" + "x" * 400_000 + "\nLAST LINE\n")
        run = self.add("--max-file-mb", "0.1")
        text = (run / "logs" / "run.log").read_text()
        self.assertIn("FIRST LINE", text)
        self.assertIn("LAST LINE", text)
        self.assertIn("middle of the log left out", text)
        meta = json.loads((run / "manifest.json").read_text())["run"]
        self.assertEqual(meta["shortened_logs"][0]["size"], log.stat().st_size)

    def test_bad_arguments(self) -> None:
        for bad in (["--area", "../x"], ["--area", "Has Space"], ["--area", "ok", "--commit", "zz"],
                    ["--area", "ok", "--when", "yesterday"], ["--area", "ok", "--verdict", "invalid"]):
            args = ["add", "--results-text", "n", *(["--verdict", "pass"] if "--verdict" not in bad else []), *bad]
            self.assertEqual(self.h(*args)[0], 2, bad)
        self.assertEqual(self.h("add", "--area", "ok", "--verdict", "pass")[0], 2)  # a report needs the result text
        self.assertEqual(self.h("verify", "../../etc")[0], 2)
        self.assertEqual(self.runs(), [])
        leftovers = list((self.hist / "runs").iterdir()) if (self.hist / "runs").exists() else []
        self.assertEqual(leftovers, [])  # a refused record leaves nothing half-written behind

    def test_reported_run(self) -> None:
        rc, out = self.h("add", "--area", "pc-report", "--machine", "pc", "--verdict", "partial", "--commit",
                         "abcdef1", "--results-text", "24 of 25 checks passed", "--reason", "one check failed")
        self.assertEqual(rc, 0, out)
        run = self.runs()[0]
        self.assertEqual(json.loads((run / "manifest.json").read_text())["run"]["record"], "reported")
        md = (run / "RUN.md").read_text()
        self.assertIn("raw logs are not in this folder", md)
        self.assertIn("user PC (Windows)", md)
        self.assertIn("## Verdict: partial", md)

    def test_run_records_exit_code_and_output(self) -> None:
        base = ["run", "--area", "cmd", "--commit", "abcdef1"]
        rc, out = self.h(*base, "--", sys.executable, "-c", "print('hello from the test'); raise SystemExit(3)")
        self.assertEqual(rc, 0, out)  # recorded; the failure is in the record
        run = self.runs()[0]
        meta = json.loads((run / "manifest.json").read_text())["run"]
        self.assertEqual((meta["exit_code"], meta["verdict"], meta["record"]), (3, "fail", "captured"))
        self.assertIn("hello from the test", (run / "logs" / "output.log").read_text())
        self.assertIn("exit code 3", (run / "RUN.md").read_text())
        rc, _ = self.h(*base, "--strict", "--", sys.executable, "-c", "raise SystemExit(1)")
        self.assertEqual(rc, 1)
        # SECURITY: the command is an argument list; shell syntax is not interpreted (CWE-78).
        rc, _ = self.h(*base, "--", sys.executable, "-c", "import sys; print(sys.argv[1])", "$(echo injected); ls")
        last = self.runs()[-1]
        self.assertIn("$(echo injected); ls", (last / "logs" / "output.log").read_text())
        self.assertIn("$(echo injected); ls", (last / "command.txt").read_text())
        env = (last / "environment.md").read_text()
        self.assertIn("**OS:**", env)
        import getpass
        import socket
        for private in (socket.gethostname(), getpass.getuser()):
            if len(private) > 4:  # SECURITY: nothing that names the machine or the person is recorded
                self.assertNotIn(private, env + (last / "RUN.md").read_text())
        self.assertEqual(self.h("verify", "--quiet", "--no-gitleaks")[0], 0)


if __name__ == "__main__":
    unittest.main()
