"""Tests for the Python node's job attestation (p2pnode/job_attest.py, NODE-SPEC 3.3, NSR-33b).

Purpose: the Python node must sign paid jobs exactly like the Go node, so the gateway's single verifier
(pay_served.go) accepts both. The shared vector is the Go node's own file, read in place, so a format change on
either side fails here. Also: the executor signs only when the command carries a well-formed nonce, never for free
jobs, and the signature covers the text it actually sent.

Security: CWE-347 (signature format and key binding), CWE-20 (malformed values are never signed). Test keys only.
"""
import hashlib
import json
import os
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from p2pnode import config, crypto, job_attest
from p2pnode.executor import Executor

VECTOR = os.path.join(os.path.dirname(__file__), "..", "..", "Go", "internal", "node", "testdata", "job-attest-vector.json")


def load_vector():
    with open(VECTOR, encoding="utf-8") as f:
        return json.load(f)


class FakeOllama:
    """Yields a fixed answer for any job, as Ollama.stream does."""

    def stream(self, name, cmd, num_predict):
        yield {"response": "hel"}
        yield {"response": "lo", "done": True, "eval_count": 2}


def run_job(identity, body):
    events = []
    ex = Executor(dict(config.DEFAULTS), FakeOllama(), lambda job_id, ev: events.append(ev), identity)
    assert ex.admit("j1") is None
    ex.run("j1", "m", dict({"prompt": "hi"}, **body))
    return events[-1]


class JobAttestTest(unittest.TestCase):
    def test_shared_vector(self):
        v = load_vector()
        ident = crypto.Identity(bytes.fromhex(v["seed_hex"]))
        self.assertEqual(ident.public_key.hex(), v["public_key_hex"])
        msg = job_attest.canonical(v["job_id"], v["attest_nonce"], v["model_digest"], v["tokens"], v["result_sha256"])
        self.assertEqual(msg.hex(), v["canonical_hex"])
        ev = {"tokens": v["tokens"], "result_sha256": v["result_sha256"]}
        job_attest.add(ev, ident, {"attest_nonce": v["attest_nonce"], "job_id": v["job_id"], "model_digest": v["model_digest"]})
        # Ed25519 is deterministic: the same seed and message give the Go node's exact signature.
        self.assertEqual(ev[job_attest.FIELD], v["signature_hex"])

    def test_executor_signs_paid_jobs_only(self):
        ident = crypto.Identity(bytes(range(32)))
        nonce, digest = "0123456789abcdef0123456789abcdef", "sha256:" + "ab" * 32
        done = run_job(ident, {"attest_nonce": nonce, "job_id": "j1", "model_digest": digest})
        self.assertEqual(done["type"], "completed")
        self.assertEqual(done["result_sha256"], hashlib.sha256(b"hello").hexdigest())
        sig = bytes.fromhex(done[job_attest.FIELD])
        # Verifies under the node's own public key, over what it sent (raises on a bad signature).
        Ed25519PublicKey.from_public_bytes(ident.public_key).verify(
            sig, job_attest.canonical("j1", nonce, digest, done["tokens"], done["result_sha256"]))
        # Free job (no nonce), or no identity: no signature, the job still completes.
        self.assertNotIn(job_attest.FIELD, run_job(ident, {"job_id": "j1", "model_digest": digest}))
        self.assertNotIn(job_attest.FIELD, run_job(None, {"attest_nonce": nonce, "job_id": "j1", "model_digest": digest}))

    def test_malformed_values_are_not_signed(self):
        ident = crypto.Identity(bytes(range(32)))
        good = {"attest_nonce": "0123456789abcdef0123456789abcdef", "job_id": "j1", "model_digest": "sha256:" + "ab" * 32}
        ok_ev = {"tokens": 3, "result_sha256": "ab" * 32}
        for body_change, ev_change in [
            ({"attest_nonce": "0123456789ABCDEF0123456789ABCDEF"}, {}),
            ({"attest_nonce": "00"}, {}),
            ({"attest_nonce": 5}, {}),
            ({"job_id": "bad id\n"}, {}),
            ({"job_id": "x" * 129}, {}),
            ({"model_digest": "a/b"}, {}),
            ({}, {"tokens": -1}),
            ({}, {"tokens": True}),
            ({}, {"tokens": 1.5}),
            ({}, {"result_sha256": "zz" * 32}),
            ({}, {"result_sha256": "ab"}),
        ]:
            ev = dict(ok_ev, **ev_change)
            job_attest.add(ev, ident, dict(good, **body_change))
            self.assertNotIn(job_attest.FIELD, ev, (body_change, ev_change))
        ev = dict(ok_ev)
        job_attest.add(ev, ident, good)
        self.assertIn(job_attest.FIELD, ev)


if __name__ == "__main__":
    unittest.main()
