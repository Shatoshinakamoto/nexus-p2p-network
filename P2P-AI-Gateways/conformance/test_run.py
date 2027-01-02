#!/usr/bin/env python3
"""test_run.py -- unit tests for the conformance runner itself (run.py), without starting any gateway.

Purpose: a conformance suite that passes everything is only useful if its checks really fail on a wrong answer.
These tests feed run.py's checks hand-made wrong responses and broken fixture files and assert that each is caught.

Security cases covered:
    - the fixture format is an allow-list: unknown keys, duplicate ids and unknown profiles are refused (CWE-20);
    - a failed body_not_contains check never prints the value it found (CWE-532);
    - the redactor hides every secret it was given, longest first, in any text (CWE-532);
    - an unknown ${variable} is an error, not an empty string (fail closed);
    - mock_expect, retry, mocks and format are allow-listed too, so a misspelt check cannot pass silently (CWE-20).

Run: python3 -m unittest P2P-AI-Gateways/conformance/test_run.py   (standard library only)
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # the runner next to this file, found through sys.path above


def resp(status=200, body=b"", headers=()):
    """Build a run.Response from parts (body may be an object, which is JSON-encoded)."""
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    return run.Response(status, list(headers), body)


class SuiteFile(unittest.TestCase):
    def write(self, obj) -> Path:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(obj, f)
        self.addCleanup(Path(f.name).unlink)
        return Path(f.name)

    def base(self):
        return {"version": 1, "profiles": {"p": {"env": {}}},
                "cases": [{"id": "a", "profile": "p", "request": {"path": "/health"}, "expect": {"status": 200}}]}

    def test_real_suite_loads(self):
        suite = run.load_suite(Path(run.HERE / "cases.json"))
        self.assertGreater(len(suite["cases"]), 50)

    def test_only_brings_what_a_case_needs(self):
        cases = [{"id": "setup.key"}, {"id": "a.first"}, {"id": "a.second", "needs": ["a.first"]},
                 {"id": "a.third", "needs": ["a.second"]}, {"id": "b.saves", "save": {"x": "id"}}, {"id": "b.other"}]
        ids = lambda only: [c["id"] for c in run.select_cases(cases, only)]
        self.assertEqual(ids("a.third"), ["setup.key", "a.first", "a.second", "a.third", "b.saves"])
        self.assertEqual(ids("b.other"), ["setup.key", "b.saves", "b.other"])
        self.assertEqual(len(ids(None)), len(cases))

    def test_refuses_bad_files(self):
        bad = []
        s = self.base(); s["cases"][0]["expct"] = {}; bad.append(("unknown case key", s))
        s = self.base(); s["cases"][0]["expect"]["stauts"] = 200; bad.append(("unknown expect key", s))
        s = self.base(); s["cases"][0]["request"]["methd"] = "GET"; bad.append(("unknown request key", s))
        s = self.base(); s["cases"].append(dict(s["cases"][0])); bad.append(("duplicate id", s))
        s = self.base(); s["cases"][0]["profile"] = "nope"; bad.append(("unknown profile", s))
        s = self.base(); del s["cases"][0]["expect"]["status"]; bad.append(("no status", s))
        s = self.base(); s["cases"][0]["gateways"] = ["go"]; bad.append(("limited without reason", s))
        s = self.base(); s["cases"][0]["gateways"] = ["java"]; s["cases"][0]["skip_reason"] = "x"
        bad.append(("unknown gateway", s))
        s = self.base(); s["profiles"]["p"]["env"] = {"PATH": "/tmp"}; bad.append(("non-GATEWAY env", s))
        s = self.base(); s["version"] = 2; bad.append(("version", s))
        s = self.base(); s["cases"][0]["mock_expect"] = {"mock": "node", "jsn": {}}; bad.append(("unknown mock_expect key", s))
        s = self.base(); s["cases"][0]["mock_expect"] = {"mock": "nodee"}; bad.append(("mock_expect names no mock", s))
        s = self.base(); s["cases"][0]["mock_expect"] = {"mock": "node", "absent": "tools"}; bad.append(("absent not a list", s))
        s = self.base(); s["cases"][0]["retry"] = {"attempts": 3, "intervl_s": 1}; bad.append(("unknown retry key", s))
        s = self.base(); s["cases"][0]["expect"]["format"] = "json-lines"; bad.append(("unknown format", s))
        s = self.base(); s["profiles"]["p"]["mocks"] = {"node": {"fail-all": True}}; bad.append(("unknown mock key", s))
        s = self.base(); s["cases"][0]["save"] = {"x": 1}; bad.append(("save value not a path", s))
        s = self.base(); s["cases"][0]["needs"] = ["a"]; bad.append(("needs itself", s))
        s = self.base(); s["cases"].insert(0, {"id": "b", "profile": "p", "needs": ["a"], "request": {"path": "/health"},
                                               "expect": {"status": 200}}); bad.append(("needs a later case", s))
        s = self.base(); s["cases"][0]["needs"] = "b"; bad.append(("needs not a list", s))
        for why, obj in bad:
            with self.subTest(why), self.assertRaises(run.SuiteError):
                run.load_suite(self.write(obj))
        run.load_suite(self.write(self.base()))  # the base itself is valid


class Checks(unittest.TestCase):
    def test_dig_and_same(self):
        doc = {"a": [{"b": 1}, {"b": True}]}
        self.assertEqual(run.dig(doc, "a.0.b"), 1)
        self.assertEqual(run.dig(doc, "a.-1.b"), True)
        self.assertIs(run.dig(doc, "a.5.b"), run._MISSING)
        self.assertTrue(run.same(2, 2.0))
        self.assertFalse(run.same(True, 1))  # JSON true is not 1

    def test_each_expectation_fails_on_a_wrong_answer(self):
        good = {"x": "y", "n": 3, "list": [1, 2], "items": [{"name": "a", "v": 1}]}
        cases = [
            ({"status": 201}, resp(200, good)),
            ({"status": 200, "json": {"x": "z"}}, resp(200, good)),
            ({"status": 200, "json": {"missing": 1}}, resp(200, good)),
            ({"status": 200, "present": ["nope"]}, resp(200, good)),
            ({"status": 200, "absent": ["x"]}, resp(200, good)),
            ({"status": 200, "types": {"x": "integer"}}, resp(200, good)),
            ({"status": 200, "len": {"list": 3}}, resp(200, good)),
            ({"status": 200, "ge": {"n": 4}}, resp(200, good)),
            ({"status": 200, "find": [{"in": "items", "where": {"name": "b"}}]}, resp(200, good)),
            ({"status": 200, "find": [{"in": "items", "where": {"name": "a"}, "json": {"v": 2}}]}, resp(200, good)),
            ({"status": 200, "headers": {"retry-after": "[0-9]+"}}, resp(200, good)),
            ({"status": 200, "headers_absent": ["x-a"]}, resp(200, good, [("X-A", "1")])),
            ({"status": 200, "body_contains": ["nothere"]}, resp(200, good)),
            ({"status": 200, "json": {"x": "y"}}, resp(200, b"not json")),
        ]
        for exp, r in cases:
            with self.subTest(exp):
                self.assertTrue(run.check_expect(exp, r, {}), "a wrong answer passed")

    def test_matching_answer_passes(self):
        r = resp(503, {"error": {"code": "no_eligible_node", "message": "m"}}, [("Retry-After", "2")])
        exp = {"status": 503, "json": {"error.code": "no_eligible_node"}, "types": {"error.message": "string"},
               "headers": {"retry-after": "[0-9]+"}}
        self.assertEqual(run.check_expect(exp, r, {}), [])

    def test_not_contains_never_prints_the_value(self):
        secret = "p2p-very-secret-value-123"
        problems = run.check_expect({"status": 200, "body_not_contains": ["${k}"]},
                                    resp(200, {"echo": secret}), {"k": secret})
        self.assertTrue(problems)
        self.assertNotIn(secret, " ".join(problems))

    def test_streams(self):
        sse_ok = (b': p2p {"job":"j"}\n\ndata: {"object":"chat.completion.chunk","choices":[{"delta":{"content":"a"}}]}'
                  b'\n\ndata: {"object":"chat.completion.chunk","choices":[{"delta":{"content":"b"}}]}\n\ndata: [DONE]\n\n')
        self.assertEqual(run.parse_sse(sse_ok), ("ab", []))
        self.assertTrue(run.parse_sse(sse_ok.replace(b"data: [DONE]\n\n", b""))[1])  # no [DONE]
        self.assertTrue(run.parse_sse(sse_ok.replace(b': p2p {"job":"j"}\n\n', b""))[1])  # no status comment
        nd = b'{"message":{"content":"a"},"done":false}\n{"message":{"content":"b"},"done":true}\n'
        self.assertEqual(run.parse_ndjson(nd, "message.content"), ("ab", []))
        self.assertTrue(run.parse_ndjson(nd.replace(b'"done":true', b'"done":false'), "message.content")[1])
        exp = {"status": 200, "format": "ndjson", "content": "abc"}
        self.assertTrue(run.check_expect(exp, resp(200, nd), {}))

    def test_completion_stream(self):
        sse = (b': p2p {"job":"j"}\n\ndata: {"object":"text_completion","choices":[{"text":"a"}]}\n\n'
               b'data: {"object":"text_completion","choices":[{"text":"b"}]}\n\ndata: [DONE]\n\n')
        self.assertEqual(run.parse_sse(sse, "completion"), ("ab", []))
        self.assertTrue(run.parse_sse(sse)[1])  # not chat.completion.chunk objects
        self.assertTrue(run.check_expect({"status": 200, "format": "sse-completion", "content": "abc"}, resp(200, sse), {}))

    def test_mock_request_json(self):
        class State:
            def snapshot(self):
                return [{"method": "POST", "path": "/api/chat", "headers": {"x-p2p-signature": "<redacted>"},
                         "body": {"model": "m", "options": {"num_predict": 4096}}}]
        mocks = {"node": (None, State())}
        self.assertTrue(run.check_mock({"mock": "node", "json": {"options.num_predict": 256}}, mocks, {}))
        self.assertTrue(run.check_mock({"mock": "node", "json": {"options.top_k": 1}}, mocks, {}))
        self.assertEqual(run.check_mock({"mock": "node", "path": "/api/chat", "headers_present": ["x-p2p-signature"],
                                         "json": {"options.num_predict": 4096, "model": "${model}"}}, mocks, {"model": "m"}), [])
        # absent: a path that exists is a difference, a missing one is not.
        self.assertTrue(run.check_mock({"mock": "node", "absent": ["options.num_predict"]}, mocks, {}))
        self.assertEqual(run.check_mock({"mock": "node", "absent": ["tools", "options.top_k"]}, mocks, {}), [])

    def test_redactor_and_substitute(self):
        red = run.Redactor()
        red.add("abcdefgh1234")
        red.add("abcdefgh12345678")
        self.assertEqual(red("x abcdefgh12345678 y abcdefgh1234"), "x <redacted> y <redacted>")
        red.add("short")  # too short to be one of ours; never redacted
        self.assertEqual(red("short"), "short")
        self.assertEqual(run.substitute({"a": ["${v}"]}, {"v": "1"}), {"a": ["1"]})
        with self.assertRaises(KeyError):
            run.substitute("${unknown}", {})


if __name__ == "__main__":
    unittest.main()
