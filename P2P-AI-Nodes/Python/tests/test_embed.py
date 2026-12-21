"""The embed command (p2pnode/embed.py, NODE-SPEC 3.2 "Embeddings"); same cases as the Go node's embed_test.go.

Vectors are packed as little-endian float32 base64; embed is refused exactly like run_inference by the policy;
input bounds, an invalid backend answer and the job slot are checked; the capabilities list the feature.
"""
import base64
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))
from mocks import wait_for  # noqa: E402
from p2pnode import embed  # noqa: E402
from test_integration import D1, D2, cmd, env  # noqa: E402,F401

import pytest  # noqa: E402


def embed_cmd(i, **body):
    body.setdefault("request_id", "em_" + i)
    body.setdefault("model_digest", D1)
    return cmd(i, "embed", **body)


def decode(s, dims):
    b = base64.b64decode(s)
    assert len(b) == 4 * dims
    return list(struct.unpack("<%df" % dims, b))


def embed_paths(ol):
    return [b for p, b in ol.requests if p == "/api/embed"]


@pytest.fixture
def ready(env):
    gw, ol, n = env
    ol.loaded.add("llama3.2:1b")
    n.cycle()
    return gw, ol, n


def test_vectors(ready):
    gw, ol, n = ready
    assert gw.capabilities["features"] == ["embed_v1", "model_info_v1", "job_attest_v1"]
    gw.send(embed_cmd("e1", input=["hello", "hi"], dimensions=3, truncate=True, options={"context_tokens": 2048}))
    n.cycle()
    assert wait_for(lambda: "e1" in gw.results)
    r = gw.results["e1"]
    assert r["ok"], r
    e = r["embed"]
    assert e["dims"] == 3 and len(e["vectors_b64"]) == 2 and e["prompt_eval_count"] == 2
    assert decode(e["vectors_b64"][0], 3) == [5.0, 0.5, -1.0]
    assert decode(e["vectors_b64"][1], 3)[0] == 2.0
    # The node sends the model by its own name and passes only the allowed options.
    req = embed_paths(ol)[-1]
    assert req == {"model": "llama3.2:1b", "input": ["hello", "hi"], "truncate": True, "dimensions": 3,
                   "options": {"num_ctx": 2048}}
    assert wait_for(lambda: n.executor.active_jobs() == 0)


@pytest.mark.parametrize("cid,body,code", [
    ("bad-id", {"request_id": "has space", "input": ["a"]}, "invalid_argument"),
    ("no-input", {"input": []}, "invalid_argument"),
    ("string-input", {"input": "a"}, "invalid_argument"),
    ("empty-item", {"input": ["a", ""]}, "invalid_argument"),
    ("token-ids", {"input": [1]}, "invalid_argument"),
    ("too-many", {"input": ["x"] * (embed.MAX_INPUTS + 1)}, "invalid_argument"),
    ("too-large", {"input": ["a" * (embed.MAX_INPUT_BYTES + 1)]}, "invalid_argument"),
    ("dims", {"input": ["a"], "dimensions": 0}, "invalid_argument"),
    ("dims-bool", {"input": ["a"], "dimensions": True}, "invalid_argument"),
    ("truncate", {"input": ["a"], "truncate": "yes"}, "invalid_argument"),
    ("not-loaded", {"input": ["a"], "model_digest": D2}, "permission_denied"),
    ("not-allowed", {"input": ["a"], "model_digest": "f" * 64}, "permission_denied"),
    ("public-net", {"input": ["a"], "origin": "public_network"}, "permission_denied"),
    ("ctx", {"input": ["a"], "options": {"context_tokens": 10 ** 9}}, "invalid_argument"),
])
def test_refusals(ready, cid, body, code):
    gw, ol, n = ready
    gw.send(embed_cmd(cid, **body))
    n.cycle()
    assert wait_for(lambda: cid in gw.results)
    r = gw.results[cid]
    assert not r["ok"] and r["error"]["code"] == code, r
    assert not embed_paths(ol), "a refused embed reached the backend"


@pytest.mark.parametrize("reply,status,code", [
    ({"embeddings": [[1, 2]]}, 0, "internal"),               # one vector for two inputs
    ({"embeddings": [[1, 2], [1]]}, 0, "internal"),          # unequal lengths
    ({"embeddings": [[1e39, 2], [1, 2]]}, 0, "internal"),    # does not fit a float32
    ({"embeddings": [[], []]}, 0, "internal"),               # empty vectors
    ({"embeddings": [[True, 2], [1, 2]]}, 0, "internal"),    # not a number
    (None, 500, "unavailable"),                               # backend error
    ({"embeddings": [[1, 2], [3, 4]]}, 0, ""),               # fine
])
def test_backend_answer_checked(ready, reply, status, code):
    gw, ol, n = ready
    ol.embed_reply, ol.embed_status = reply, status
    gw.send(embed_cmd("b", input=["a", "b"]))
    n.cycle()
    assert wait_for(lambda: "b" in gw.results)
    r = gw.results["b"]
    if code:
        assert not r["ok"] and r["error"]["code"] == code, r
        assert "backend failure" not in str(r)  # SECURITY: the backend's error is not echoed (CWE-209)
    else:
        assert r["ok"] and r["embed"]["dims"] == 2
    assert wait_for(lambda: n.executor.active_jobs() == 0)


def test_counts_as_job(ready):
    """An embed takes a job slot, so max_concurrent_jobs refuses it when no slot is free."""
    gw, ol, n = ready
    n.cfg["max_concurrent_jobs"] = 0
    gw.send(embed_cmd("busy", input=["a"]))
    n.cycle()
    assert wait_for(lambda: "busy" in gw.results)
    assert gw.results["busy"]["error"]["code"] == "resource_exhausted"
    assert not embed_paths(ol)
