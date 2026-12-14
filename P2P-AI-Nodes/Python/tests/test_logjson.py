"""Tests of the opt-in JSON logs (p2pnode/logjson.py, PRC-B-17): one line per record, fields ts/level/msg,
log injection (CR/LF/control chars/quotes) cannot forge a second line (CWE-117), no traceback is emitted (CWE-532),
and only P2P_NODE_LOG_JSON=1 or the flag enables the mode."""
import io
import json
import logging
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from p2pnode import logjson  # noqa: E402


def _emit(fn):
    buf = io.StringIO()
    logjson.configure(True, buf)
    try:
        fn(logging.getLogger("t"))
    finally:
        logging.getLogger().handlers[:] = []
    return buf.getvalue()


class LogJsonTest(unittest.TestCase):
    def test_fields(self):
        out = _emit(lambda l: l.warning("hello %s", "x"))
        o = json.loads(out)
        self.assertEqual(set(o), {"ts", "level", "msg"})
        self.assertEqual((o["level"], o["msg"]), ("warn", "hello x"))
        self.assertRegex(o["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")

    def test_injection_is_one_line(self):
        evil = 'a"\r\n{"ts":"x","level":"error","msg":"forged"}\x00\x1b[31m\u2028'
        out = _emit(lambda l: l.info("peer said %s", evil))
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(json.loads(out)["msg"], "peer said " + evil)  # round-trips, nothing was dropped
        for ch in "\r\x00\x1b\u2028":
            self.assertNotIn(ch, out)

    def test_no_traceback(self):
        def f(l):
            try:
                raise ValueError("secret-token")
            except ValueError:
                l.exception("failed")
        out = _emit(f)
        self.assertNotIn("secret-token", out)
        self.assertNotIn("Traceback", out)

    def test_wanted_allow_list(self):
        with mock.patch.dict(os.environ, {"P2P_NODE_LOG_JSON": "yes"}):
            self.assertFalse(logjson.wanted(False))
        with mock.patch.dict(os.environ, {"P2P_NODE_LOG_JSON": "1"}):
            self.assertTrue(logjson.wanted(False))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(logjson.wanted(False))
            self.assertTrue(logjson.wanted(True))


if __name__ == "__main__":
    unittest.main()


class JobFieldsTest(unittest.TestCase):
    """PRC-E-11: job records carry event_id, peer_id, job_id, stage_id, model_digest and timings; hostile values are
    dropped (CWE-117); no prompt text is written (CWE-532)."""

    def test_job_fields(self):
        from p2pnode import joblog
        logjson.set_peer_id("peer0123")
        dg = "ab" * 32
        out = _emit(lambda l: (
            joblog.accepted("j1", {"gateway_request_id": "req-1", "model_digest": dg, "stage_id": "s2", "messages": "SECRET"}),
            joblog.accepted("j2", {"model_digest": "zz\n", "stage_id": 'bad"\nid'}),
            joblog.ended("j1", {"type": "completed", "tokens": 3, "eval_duration": 1234}),
        ))
        lines = out.strip().split("\n")
        self.assertEqual(len(lines), 3)
        self.assertNotIn("SECRET", out)
        a, b, e = (json.loads(x) for x in lines)
        self.assertEqual((a["peer_id"], a["job_id"], a["model_digest"], a["stage_id"]), ("peer0123", "j1", dg, "s2"))
        self.assertTrue(a["event_id"].startswith("evt-") and a["event_id"] != b["event_id"])
        self.assertNotIn("model_digest", b)
        self.assertNotIn("stage_id", b)
        self.assertEqual((e["model_digest"], e["eval_duration_ns"], e["tokens"]), (dg, 1234, 3))
        self.assertIn("duration_ms", e)
        logjson.set_peer_id("")
