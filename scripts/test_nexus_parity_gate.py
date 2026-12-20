#!/usr/bin/env python3
"""Unit tests for scripts/nexus_parity_gate.py (ADR-038 E3). No model, no network: two fake engines on loopback.

Covers: a matching runtime passes; a different greedy answer, a wrong answer, a different tool call, a missing
Ollama tool call, a missing model digest and an HTTP error all fail (fail closed); redirects are refused so the
token cannot leave (CWE-522); the token is never written to the result (CWE-532); the URL policy refuses non-loopback
and non-http(s) URLs (CWE-918); the pass list refuses unknown keys, bad shapes, duplicates and long validity
(CWE-20); ``add`` refuses a failed or incomplete result and never writes a list that would not validate; the
repository's own deploy/nexus/parity-pass-list.json validates. Also replays the shared pass-list vectors in
scripts/testdata/nexus-parity/ that the Go node and gateway tests read too.
Run: python3 -I scripts/test_nexus_parity_gate.py
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT = Path(__file__).with_name("nexus_parity_gate.py")
SPEC = importlib.util.spec_from_file_location("nexus_parity_gate", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load nexus_parity_gate.py")
G = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(G)

ROOT = SCRIPT.resolve().parents[1]
VECTORS = ROOT / "scripts" / "testdata" / "nexus-parity"
DIGEST = "ab" * 32
TOKEN = "t" * 40
ANSWERS = {p["prompt"]: p["expected"] for p in G.PROMPTS}
CALL = [{"function": {"name": "get_weather", "arguments": {"city": "Paris"}}}]


class Engine:
    """A fake Ollama-compatible engine. ``answers`` maps prompt -> content; ``calls`` is the tool-call answer."""

    def __init__(self, *, answers=None, calls=None, digest=DIGEST, version="0.1.0", need_token=None,
                 redirect=False, fail_chat=False):
        self.answers = dict(ANSWERS if answers is None else answers)
        self.calls, self.digest, self.version = (CALL if calls is None else calls), digest, version
        self.need_token, self.redirect, self.fail_chat = need_token, redirect, fail_chat
        self.seen_auth: list[str | None] = []
        self.seen_think: list[object] = []  # the `think` field of each /api/chat body ("ABSENT" when omitted)
        engine = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # keep test output quiet
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _auth(self):
                engine.seen_auth.append(self.headers.get("Authorization"))
                if engine.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:9/steal")
                    self.end_headers()
                    return False
                if engine.need_token and self.headers.get("Authorization") != "Bearer " + engine.need_token:
                    self._send(401, {"error": "unauthorized"})
                    return False
                return True

            def do_GET(self):
                if not self._auth():
                    return
                if self.path == "/api/tags":
                    self._send(200, {"models": [{"name": "m:1b", "digest": engine.digest}]})
                elif self.path == "/api/version":
                    self._send(200, {"version": engine.version})
                else:
                    self._send(404, {})

            def do_POST(self):
                if not self._auth():
                    return
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                engine.seen_think.append(body.get("think", "ABSENT"))
                if engine.fail_chat:
                    self._send(500, {"error": "boom"})
                    return
                assert body["options"]["temperature"] == 0 and body["options"]["top_k"] == 1
                if body.get("tools"):
                    self._send(200, {"message": {"role": "assistant", "content": "", "tool_calls": engine.calls}})
                    return
                prompt = body["messages"][0]["content"]
                self._send(200, {"message": {"role": "assistant", "content": engine.answers.get(prompt, "?")}})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.engines: list[Engine] = []

    def tearDown(self):
        for e in self.engines:
            e.close()
        self.tmp.cleanup()

    def eng(self, **kw) -> Engine:
        e = Engine(**kw)
        self.engines.append(e)
        return e

    def run_gate(self, ollama: Engine, runtime: Engine, token_file: str | None = None, think: str | None = None):
        out = self.dir / "result.json"
        argv = ["run", "--ollama-url", ollama.url, "--runtime-url", runtime.url, "--model", "m:1b",
                "--out", str(out), "--timeout", "5"]
        if token_file:
            argv += ["--runtime-token-file", token_file]
        if think:
            argv += ["--think", think]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = G.main(argv)
        return code, (json.loads(out.read_text()) if out.exists() else None)

    def test_matching_runtime_passes(self):
        code, res = self.run_gate(self.eng(), self.eng())
        self.assertEqual(code, 0)
        self.assertEqual(res["verdict"], "pass")
        self.assertEqual(res["passed_checks"], len(G.PROMPTS) + 1)
        self.assertEqual(res["ollama_digest"], DIGEST)
        self.assertEqual(res["runtime_digest"], DIGEST)  # NR-8: the runtime's container digest is pinned
        self.assertEqual(res["engine_version"], "0.1.0")

    def test_think_default_auto_omits_the_key(self):
        # Unchanged behaviour: with no --think, the `think` field is never sent to either engine.
        ollama, runtime = self.eng(), self.eng()
        code, res = self.run_gate(ollama, runtime)
        self.assertEqual(code, 0)
        self.assertEqual(res["think"], "auto")
        self.assertTrue(ollama.seen_think and all(t == "ABSENT" for t in ollama.seen_think), ollama.seen_think)
        self.assertTrue(runtime.seen_think and all(t == "ABSENT" for t in runtime.seen_think), runtime.seen_think)

    def test_think_off_sends_false_to_both_engines(self):
        # NR-8: a thinking model is graded on its answer phase; think:false goes to BOTH sides so the greedy
        # comparison stays apples-to-apples. Every /api/chat call (prompts + tool) must carry it.
        ollama, runtime = self.eng(), self.eng()
        code, res = self.run_gate(ollama, runtime, think="off")
        self.assertEqual(code, 0)
        self.assertEqual(res["think"], "off")
        self.assertTrue(ollama.seen_think and all(t is False for t in ollama.seen_think), ollama.seen_think)
        self.assertTrue(runtime.seen_think and all(t is False for t in runtime.seen_think), runtime.seen_think)
        self.assertEqual(len(ollama.seen_think), len(G.PROMPTS) + 1)  # every prompt and the tool call

    def test_think_on_sends_true_to_both_engines(self):
        ollama, runtime = self.eng(), self.eng()
        code, _ = self.run_gate(ollama, runtime, think="on")
        self.assertEqual(code, 0)
        self.assertTrue(all(t is True for t in ollama.seen_think) and all(t is True for t in runtime.seen_think))

    def test_think_off_strips_runtime_think_block(self):
        # NR-8 PC finding: a runtime can ignore think:false and still emit an empty <think>…</think> prefix before
        # the same answer. With --think off the gate drops that leading block, so the answers match and it passes.
        runtime_answers = {p["prompt"]: "<think>\n\n</think>\n\n" + ANSWERS[p["prompt"]] for p in G.PROMPTS}
        code, res = self.run_gate(self.eng(), self.eng(answers=runtime_answers), think="off")
        self.assertEqual(code, 0, res)
        by = {c["name"]: c for c in res["checks"] if c["name"] != "tool_call"}
        self.assertTrue(all(c.get("runtime_think_block_stripped") for c in by.values()), res["checks"])
        self.assertTrue(all(c["same_output"] for c in by.values()))

    def test_strip_leading_think_only_at_start(self):
        self.assertEqual(G.strip_leading_think("<think>\n\n</think>\n\n42"), "42")
        self.assertEqual(G.strip_leading_think("  <think>reasoning</think>  hi "), "hi ")
        self.assertEqual(G.strip_leading_think("the answer mentions <think> inline"), "the answer mentions <think> inline")
        self.assertEqual(G.strip_leading_think("<think>unterminated 42"), "<think>unterminated 42")
        self.assertEqual(G.strip_leading_think("plain answer"), "plain answer")

    def test_different_greedy_output_fails(self):
        answers = dict(ANSWERS)
        answers[G.PROMPTS[0]["prompt"]] = "NEXUS_LIVE_OK_7319 "  # same after strip: still passes
        answers[G.PROMPTS[1]["prompt"]] = "The answer is 42"
        code, res = self.run_gate(self.eng(), self.eng(answers=answers))
        self.assertEqual(code, 1)
        by = {c["name"]: c for c in res["checks"]}
        self.assertEqual(by["exact_marker"]["status"], "pass")
        self.assertEqual(by["simple_arithmetic"]["status"], "fail")
        self.assertFalse(by["simple_arithmetic"]["same_output"])

    def test_both_wrong_but_identical_passes_that_prompt(self):
        answers = dict(ANSWERS)
        answers[G.PROMPTS[2]["prompt"]] = "15"
        code, res = self.run_gate(self.eng(answers=answers), self.eng(answers=answers))
        self.assertEqual(code, 0, res)  # parity, not quality: the runtime is as good as Ollama here

    def test_tool_call_mismatch_fails(self):
        other = [{"function": {"name": "get_weather", "arguments": {"city": "Lyon"}}}]
        code, res = self.run_gate(self.eng(), self.eng(calls=other))
        self.assertEqual(code, 1)
        self.assertEqual(res["checks"][-1]["status"], "fail")

    def test_tool_call_string_arguments_match_object(self):
        as_text = [{"function": {"name": "get_weather", "arguments": json.dumps({"city": "Paris"})}}]
        code, _ = self.run_gate(self.eng(), self.eng(calls=as_text))
        self.assertEqual(code, 0)

    def test_no_baseline_tool_call_fails_closed(self):
        code, res = self.run_gate(self.eng(calls=[]), self.eng(calls=[]))
        self.assertEqual(code, 1)
        self.assertIn("unproven", res["checks"][-1]["reason"])

    def test_missing_digest_fails(self):
        code, res = self.run_gate(self.eng(digest="not-a-digest"), self.eng())
        self.assertEqual(code, 1)
        self.assertEqual(res["checks"][0]["name"], "setup")

    def test_runtime_error_fails(self):
        code, res = self.run_gate(self.eng(), self.eng(fail_chat=True))
        self.assertEqual(code, 1)
        self.assertIn("http 500", res["checks"][0]["reason"])

    def test_token_sent_only_to_runtime_and_never_written(self):
        tf = self.dir / "tok"
        tf.write_text(TOKEN + "\n")
        ollama, runtime = self.eng(), self.eng(need_token=TOKEN)
        code, _ = self.run_gate(ollama, runtime, str(tf))
        self.assertEqual(code, 0)
        self.assertTrue(all(a is None for a in ollama.seen_auth))
        self.assertIn("Bearer " + TOKEN, runtime.seen_auth)
        self.assertNotIn(TOKEN, (self.dir / "result.json").read_text())

    def test_wrong_token_fails(self):
        tf = self.dir / "tok"
        tf.write_text("x" * 40)
        code, res = self.run_gate(self.eng(), self.eng(need_token=TOKEN), str(tf))
        self.assertEqual(code, 1)
        self.assertIn("http 401", res["checks"][0]["reason"])

    def test_redirect_refused(self):
        code, res = self.run_gate(self.eng(), self.eng(redirect=True))
        self.assertEqual(code, 1)
        self.assertIn("http 302", res["checks"][0]["reason"])

    def test_bad_token_file_is_usage_error(self):
        tf = self.dir / "tok"
        tf.write_text("short")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = G.main(["run", "--runtime-token-file", str(tf), "--model", "m", "--out", str(self.dir / "o")])
        self.assertEqual(code, 2)
        self.assertNotIn("short", err.getvalue())


class UrlPolicyTests(unittest.TestCase):
    def test_loopback_ok(self):
        self.assertEqual(G.check_url("http://127.0.0.1:11434/", False), "http://127.0.0.1:11434")

    def test_refusals(self):
        for url in ("http://169.254.169.254", "http://8.8.8.8:11434", "file:///etc/passwd", "ftp://127.0.0.1",
                    "http://user:pw@127.0.0.1", "http://127.0.0.1/api", "http://127.0.0.1?x=1"):
            with self.subTest(url=url), self.assertRaises(G.GateError):
                G.check_url(url, False)

    def test_remote_needs_https(self):
        with self.assertRaises(G.GateError):
            G.check_url("http://8.8.8.8", True)
        self.assertEqual(G.check_url("https://8.8.8.8", True), "https://8.8.8.8")


def entry(**kw):
    e = {"model": "qwen2.5:0.5b", "ollama_digest": DIGEST, "engine_version": "0.1.0", "nexus_ref": "c" * 40,
         "policy": "q8_0", "passed": "2026-12-02", "expires": "2027-03-02",
         "evidence": "2026-12-02_101500Z_nexus-parity_abcdef1"}
    e.update(kw)
    return e


class PassListTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, doc) -> Path:
        p = self.dir / "list.json"
        p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
        return p

    def test_repo_list_validates(self):
        G.load_list(ROOT / "deploy" / "nexus" / "parity-pass-list.json")

    def test_good_entry(self):
        G.load_list(self.write({"format": 1, "entries": [entry()]}))

    def test_refusals(self):
        bad = {
            "unknown top key": {"format": 1, "entries": [], "x": 1},
            "format 2": {"format": 2, "entries": []},
            "entries not list": {"format": 1, "entries": {}},
            "unknown entry key": {"format": 1, "entries": [dict(entry(), extra=1)]},
            "missing key": {"format": 1, "entries": [{k: v for k, v in entry().items() if k != "policy"}]},
            "digest upper": {"format": 1, "entries": [entry(ollama_digest="AB" * 32)]},
            "markup model": {"format": 1, "entries": [entry(model="<script>")]},
            "version space": {"format": 1, "entries": [entry(engine_version="0.1 beta")]},
            "short ref": {"format": 1, "entries": [entry(nexus_ref="abc")]},
            "bad date": {"format": 1, "entries": [entry(passed="2026-13-01")]},
            "expires before": {"format": 1, "entries": [entry(expires="2026-12-01")]},
            "too long": {"format": 1, "entries": [entry(expires="2027-12-02")]},
            "evidence path": {"format": 1, "entries": [entry(evidence="../../etc/passwd")]},
            "duplicate": {"format": 1, "entries": [entry(), entry(policy="f16")]},
            "too many": {"format": 1, "entries": [entry(model=f"m{i}") for i in range(G.MAX_ENTRIES + 1)]},
        }
        for name, doc in bad.items():
            with self.subTest(name), self.assertRaises(G.GateError):
                G.load_list(self.write(doc))
        with self.assertRaises(G.GateError):
            G.load_list(self.write("not json"))
        with self.assertRaises(G.GateError):
            G.load_list(self.write(" " * (G.MAX_LIST_BYTES + 1)))

    def test_shared_vectors(self):
        for p in sorted(VECTORS.glob("valid-*.json")):
            with self.subTest(p.name):
                G.load_list(p)
        invalid = sorted(VECTORS.glob("invalid-*.json"))
        self.assertGreaterEqual(len(invalid), 3)
        for p in invalid:
            with self.subTest(p.name), self.assertRaises(G.GateError):
                G.load_list(p)

    def result(self, **kw):
        res = {"kind": "nexus-parity-result", "format": 1, "model": "qwen2.5:0.5b", "ollama_digest": DIGEST,
               "engine_version": "0.1.0", "verdict": "pass",
               "checks": [{"name": f"c{i}", "status": "pass"} for i in range(len(G.PROMPTS) + 1)]}
        res.update(kw)
        p = self.dir / "result.json"
        p.write_text(json.dumps(res))
        return p

    def add(self, result: Path, lst: Path, **kw):
        argv = ["add", "--list", str(lst), "--result", str(result), "--evidence",
                kw.get("evidence", "2026-12-02_101500Z_nexus-parity_abcdef1"), "--nexus-ref",
                kw.get("ref", "c" * 40), "--today", "2026-12-02"]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return G.main(argv)

    def test_add_passed_result(self):
        lst = self.write({"format": 1, "entries": []})
        self.assertEqual(self.add(self.result(), lst), 0)
        doc = G.load_list(lst)
        self.assertEqual(doc["entries"][0]["expires"], "2027-03-02")
        self.assertEqual(doc["entries"][0]["model"], "qwen2.5:0.5b")

    def test_add_native_pin(self):
        # NR-8: a result with the runtime's container digest adds the native pin; a bad one adds none.
        lst = self.write({"format": 1, "entries": []})
        self.assertEqual(self.add(self.result(runtime_model="qwen-t", runtime_digest="1" * 64), lst), 0)
        e = G.load_list(lst)["entries"][0]
        self.assertEqual((e["runtime_model"], e["runtime_digest"]), ("qwen-t", "1" * 64))
        lst2 = self.dir / "list2.json"
        lst2.write_text(json.dumps({"format": 1, "entries": []}))
        self.assertEqual(self.add(self.result(runtime_model="a/b", runtime_digest="1" * 64), lst2), 0)
        self.assertNotIn("runtime_digest", G.load_list(lst2)["entries"][0])

    def test_native_pin_shapes(self):
        G.load_list(self.write({"format": 1, "entries": [entry(runtime_model="qwen-t", runtime_digest="1" * 64),
                                                        entry(runtime_model="qwen-t", runtime_digest="2" * 64)]}))
        for name, e in {"model only": entry(runtime_model="qwen-t"), "digest only": entry(runtime_digest="1" * 64),
                        "bad digest": entry(runtime_model="qwen-t", runtime_digest="X"),
                        "slash": entry(runtime_model="a/b", runtime_digest="1" * 64),
                        "not string": entry(runtime_model=1, runtime_digest="1" * 64)}.items():
            with self.subTest(name), self.assertRaises(G.GateError):
                G.load_list(self.write({"format": 1, "entries": [e]}))

    def test_add_refuses_failed_or_incomplete(self):
        lst = self.write({"format": 1, "entries": []})
        before = lst.read_text()
        for res in (self.result(verdict="fail"),
                    self.result(checks=[{"name": "c", "status": "pass"}]),
                    self.result(checks=[{"name": f"c{i}", "status": "fail" if i == 0 else "pass"}
                                        for i in range(len(G.PROMPTS) + 1)]),
                    self.result(kind="other"),
                    self.result(model="<b>x</b>")):
            with self.subTest(res=res.read_text()[:60]):
                self.assertEqual(self.add(res, lst), 2)
                self.assertEqual(lst.read_text(), before)  # nothing written

    def test_add_refuses_duplicate_without_writing(self):
        lst = self.write({"format": 1, "entries": [entry()]})
        before = lst.read_text()
        self.assertEqual(self.add(self.result(), lst), 2)
        self.assertEqual(lst.read_text(), before)

    def test_add_refuses_bad_ref_and_evidence(self):
        lst = self.write({"format": 1, "entries": []})
        self.assertEqual(self.add(self.result(), lst, ref="main"), 2)
        self.assertEqual(self.add(self.result(), lst, evidence="x/../y"), 2)

    def test_check_cli_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(G.main(["check", str(self.write({"format": 1, "entries": []}))]), 0)
            self.assertEqual(G.main(["check", str(self.write({"format": 9}))]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
