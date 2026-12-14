"""Multi-node smoke test (TEST ONLY) for deploy/compose.yml + deploy/compose.multi.yml, stdlib only.

Two nodes attach to the gateway, each with its own mock Ollama, as two providers would:
  node A (SMOKE_NODE_NAME, default compose-node)     serves SMOKE_MODEL only        (mock at SMOKE_MOCK_A_URL)
  node B (SMOKE_NODE_NAME_B, default compose-node-b) serves SMOKE_MODEL and _MODEL_B (mock at SMOKE_MOCK_B_URL)
The mocks count the generations they serve per model (GET /mock/stats), so the smoke can tell which node
served a request. scripts/p2p.py docker-multi runs it once per phase (SMOKE_PHASE) and changes the stack
in between:
  both           both nodes online and routed; model B is served only by node B; model A is served.
                 Prints PEER_B=<the 6 hex of node B's gateway name> for the last phase.
  b-ollama-down  node B's Ollama is stopped, node B stays attached: model A still answers, every time
                 from node A's Ollama (the gateway fails over or routes around node B); model B fails
                 closed with 5xx instead of being served by node A.
  b-node-down    node B is stopped: it leaves routing, model A is served by node A, and model B gets 503.
  b-back         node B is started again: it comes back under the same name (same identity key,
                 SMOKE_PEER_B), with no third node record, and serves model B again.
  overload       (PRC-B-04) node B, the only provider of model B, is held at its in-flight limit
                 (GATEWAY_NODE_MAX_INFLIGHT=1 in compose.multi.yml) by one slow stream: a second model B
                 request is refused with 503 no_capacity, model A is still served, and after the slow
                 stream is dropped model B is served again.
  three-nodes    (PRC-B-04) a third node C (compose profile multi3, its own mock) is attached: three nodes
                 online, model C only on node C, and model A spread over the nodes' Ollamas together.
Each phase creates one user key and revokes it in a finally block. Exit 0 only if every check passes.

Env: SMOKE_GATEWAY, GATEWAY_ADMIN_KEY, SMOKE_MODEL, SMOKE_NODE_NAME as for deploy/smoke.py (its helpers
are reused), plus SMOKE_MODEL_B, SMOKE_NODE_NAME_B, SMOKE_MOCK_A_URL, SMOKE_MOCK_B_URL, SMOKE_PHASE and,
for b-back, SMOKE_PEER_B.

Security: a test client for a private compose network. Every input is validated before use: the phase
and peer id against allow-lists, node and model names against the runtime's name alphabet, URLs as
http(s) without userinfo (CWE-20). The admin key is sent only as a bearer header and nothing secret is
printed. The checks also assert fail-closed routing: a model is never answered by a node that does not
offer it (NIST SP 800-53 SC-7, SI-10 as a test).
"""
import os
import re
import sys
import time
import urllib.error
import urllib.request

import smoke
from smoke import ADMIN, call, check, js, pace

PHASES = ("both", "b-ollama-down", "b-node-down", "b-back", "overload", "three-nodes")
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}")
HEX6_RE = re.compile(r"[0-9a-f]{6}")
# Requests per check: enough that a scheduler which spreads load would send some to node B.
REQUESTS = 4
WAIT_S = 90


def need(name, value, pattern):
    """Return value if it fully matches pattern, else exit 2 without echoing it (CWE-20, CWE-117)."""
    if not pattern.fullmatch(value or ""):
        print(f"{name} is missing or invalid", file=sys.stderr)
        sys.exit(2)
    return value


PHASE = os.environ.get("SMOKE_PHASE", "").strip()
if PHASE not in PHASES:
    print("SMOKE_PHASE must be one of: " + ", ".join(PHASES), file=sys.stderr)
    sys.exit(2)
MODEL_A = need("SMOKE_MODEL", smoke.MODEL, MODEL_RE)
MODEL_B = need("SMOKE_MODEL_B", os.environ.get("SMOKE_MODEL_B", "mock-model-b:1b"), MODEL_RE)
NAME_A = smoke.LIVE_NODE_NAME  # validated by smoke.py
NAME_B = need("SMOKE_NODE_NAME_B", os.environ.get("SMOKE_NODE_NAME_B", "compose-node-b"), NAME_RE)
MOCK_A = smoke._http_url("SMOKE_MOCK_A_URL", os.environ.get("SMOKE_MOCK_A_URL", "http://mock-ollama:11434"))
MOCK_B = smoke._http_url("SMOKE_MOCK_B_URL", os.environ.get("SMOKE_MOCK_B_URL", "http://mock-ollama-b:11434"))
MODEL_C = os.environ.get("SMOKE_MODEL_C", "mock-model-c:1b")
NAME_C = os.environ.get("SMOKE_NODE_NAME_C", "compose-node-c")
MOCK_C = smoke._http_url("SMOKE_MOCK_C_URL", os.environ.get("SMOKE_MOCK_C_URL", "http://mock-ollama-c:11434"))
PEER_B = os.environ.get("SMOKE_PEER_B", "").strip()
if PHASE == "b-back":
    need("SMOKE_PEER_B", PEER_B, HEX6_RE)
if PHASE == "three-nodes":
    need("SMOKE_MODEL_C", MODEL_C, MODEL_RE)
    need("SMOKE_NODE_NAME_C", NAME_C, NAME_RE)
if MODEL_A == MODEL_B or NAME_A == NAME_B:
    print("the two models and the two node names must differ", file=sys.stderr)
    sys.exit(2)


def suffix_of(name, base):
    """The 6 hex the gateway appends to ``base`` (``<node name>-<6 hex of peer id>``), or None."""
    prefix = base + "-"
    rest = name[len(prefix):] if name.startswith(prefix) else ""
    return rest if HEX6_RE.fullmatch(rest) else None


def classify(nodes):
    """Split /v1/status node records into (node A records, node B records, others)."""
    a, b, other = [], [], []
    for n in nodes:
        name = str(n.get("name", ""))
        # B first: "compose-node-b-<hex>" also starts with "compose-node-", but its rest is not 6 hex.
        if suffix_of(name, NAME_B):
            b.append(n)
        elif suffix_of(name, NAME_A):
            a.append(n)
        else:
            other.append(n)
    return a, b, other


def wait_status(want):
    """Poll /v1/status for up to WAIT_S until want(a, b, other) holds; return the last (a, b, other, raw)."""
    a = b = other = []
    raw = b""
    for _ in range(WAIT_S):
        s, raw = call("GET", "/v1/status", ADMIN)
        a, b, other = classify(js(raw).get("nodes") or [])
        if s == 200 and want(a, b, other):
            break
        time.sleep(1)
    return a, b, other, raw


def generations(url):
    """Generations per model served by the mock at ``url``; {} if it does not answer (it may be down)."""
    try:
        with urllib.request.urlopen(url + "/mock/stats", timeout=10) as r:
            g = js(r.read()).get("generations")
            return g if isinstance(g, dict) else {}
    except (OSError, urllib.error.URLError):
        return {}


def served(before, after, model):
    return int(after.get(model, 0)) - int(before.get(model, 0))


def chat(key, model):
    """One non-streamed chat request; return (status, answer text)."""
    pace()
    s, raw = call("POST", "/v1/chat/completions", key,
                  {"model": model, "messages": [{"role": "user", "content": "hi"}], "stream": False})
    txt = ((js(raw).get("choices") or [{}])[0].get("message") or {}).get("content", "")
    return s, txt


def burst(key, model):
    """REQUESTS chat requests; return (statuses, the two mocks' generation deltas for ``model``)."""
    ga, gb = generations(MOCK_A), generations(MOCK_B)
    out = [chat(key, model) for _ in range(REQUESTS)]
    da, db = served(ga, generations(MOCK_A), model), served(gb, generations(MOCK_B), model)
    return out, da, db


def online(records):
    return [n for n in records if n.get("online")]


def phase_both(key):
    a, b, other, raw = wait_status(lambda a, b, o: len(online(a)) == 1 and len(online(b)) == 1 and not o)
    check("both nodes are online and routed, and no other node is", len(online(a)) == 1 and len(online(b)) == 1
          and len(a) == 1 and len(b) == 1 and not other, raw)
    models_a = sorted((a or [{}])[0].get("models") or [])
    models_b = sorted((b or [{}])[0].get("models") or [])
    check("node A advertises only model A", models_a == [MODEL_A], models_a)
    check("node B advertises models A and B", models_b == sorted([MODEL_A, MODEL_B]), models_b)
    pace()
    s, raw = call("GET", "/v1/models", key)
    ids = sorted(m.get("id") for m in js(raw).get("data", []))
    check("/v1/models lists both models once", s == 200 and ids == sorted([MODEL_A, MODEL_B]), (s, ids))
    out, da, db = burst(key, MODEL_B)
    check(f"model B: {REQUESTS} requests answered, every one by node B's Ollama",
          all(s == 200 and t.strip() for s, t in out) and db == REQUESTS and da == 0, (out, da, db))
    out, da, db = burst(key, MODEL_A)
    check(f"model A: {REQUESTS} requests answered, by the two nodes' Ollamas together",
          all(s == 200 and t.strip() for s, t in out) and da + db == REQUESTS, (out, da, db))
    print(f"INFO model A served by node A {da}x, node B {db}x", flush=True)
    peer = suffix_of(str((b or [{}])[0].get("name", "")), NAME_B) or ""
    if peer:
        print("PEER_B=" + peer, flush=True)


def phase_b_ollama_down(key):
    a, _b, other, raw = wait_status(lambda a, b, o: len(online(a)) == 1)
    check("node A is online", len(online(a)) == 1 and not other, raw)
    out, da, db = burst(key, MODEL_A)
    check(f"model A: {REQUESTS} requests answered while node B's Ollama is down, all by node A",
          all(s == 200 and t.strip() for s, t in out) and da == REQUESTS, (out, da, db))
    out, _, _ = burst(key, MODEL_B)
    check("model B fails closed (5xx) while its only provider's Ollama is down",
          all(500 <= s < 600 for s, _ in out), out)


def phase_b_node_down(key):
    a, b, other, raw = wait_status(lambda a, b, o: len(online(a)) == 1 and not online(b))
    check("node B has left routing and node A is online", len(online(a)) == 1 and not online(b) and not other, raw)
    out, da, db = burst(key, MODEL_A)
    check(f"model A: {REQUESTS} requests answered with node B stopped, all by node A",
          all(s == 200 and t.strip() for s, t in out) and da == REQUESTS and db == 0, (out, da, db))
    out, _, _ = burst(key, MODEL_B)
    check("model B gets 503 with its only node stopped", all(s == 503 for s, _ in out), out)


def phase_b_back(key):
    a, b, other, raw = wait_status(lambda a, b, o: len(online(a)) == 1 and len(online(b)) == 1)
    names_b = [suffix_of(str(n.get("name", "")), NAME_B) for n in b]
    check("node B is back under the same name (same identity key), with no extra node record",
          len(online(a)) == 1 and len(online(b)) == 1 and names_b == [PEER_B] and len(a) == 1 and not other,
          (names_b, raw))
    out, da, db = burst(key, MODEL_B)
    check(f"model B: {REQUESTS} requests answered again, every one by node B's Ollama",
          all(s == 200 and t.strip() for s, t in out) and db == REQUESTS and da == 0, (out, da, db))


def phase_overload(key):
    """PRC-B-04: node B at its in-flight limit refuses more work with a stable code; it recovers."""
    a, b, other, raw = wait_status(lambda a, b, o: len(online(a)) == 1 and len(online(b)) == 1)
    check("both nodes are online before the overload", len(online(a)) == 1 and len(online(b)) == 1 and not other, raw)
    ask = [{"role": "user", "content": smoke.SLOW_MARKER + " Count from 1 to 200, one number per line."}]
    conn, resp = smoke.open_stream("/v1/chat/completions", key, {"model": MODEL_B, "messages": ask, "stream": True})
    try:
        check("a slow model B stream starts and holds node B", resp.status == 200 and smoke.first_content(resp),
              resp.status)
        # SECURITY: the refusal must be the gateway's own capacity answer, never a node fault or a silent re-route to
        # a node that does not offer the model (NIST SC-5, SC-7).
        pace()
        s, raw = call("POST", "/v1/chat/completions", key, {"model": MODEL_B, "stream": False,
                                                            "messages": [{"role": "user", "content": "hi"}]})
        check("a second model B request is refused 503 no_capacity while node B is at its limit",
              s == 503 and smoke.error_code(raw) == "no_capacity", (s, raw))
        out, da, _db = burst(key, MODEL_A)
        check("model A is still served while node B is overloaded",
              all(s == 200 and t.strip() for s, t in out) and da >= 1, (out, da))
    finally:
        smoke.drop(conn, resp)
    # The dropped stream frees node B's slot (the gateway cancels the node job); allow a short drain.
    ok = False
    for _ in range(30):
        s, _t = chat(key, MODEL_B)
        if s == 200:
            ok = True
            break
        time.sleep(1)
    check("model B is served again after the slow stream is dropped", ok)


def phase_three_nodes(key):
    """PRC-B-04: three attached nodes; model C only on node C; model A spread over the Ollamas."""
    def three(a, b, o):
        return len(online(a)) == 1 and len(online(b)) == 1 and len([n for n in online(o)
                                                                    if suffix_of(str(n.get("name", "")), NAME_C)]) == 1
    a, b, other, raw = wait_status(three)
    c = [n for n in other if suffix_of(str(n.get("name", "")), NAME_C)]
    check("three nodes are online and routed, and no other node is",
          len(online(a)) == 1 and len(online(b)) == 1 and len(online(c)) == 1 and len(other) == len(c), raw)
    models_c = sorted((c or [{}])[0].get("models") or [])
    check("node C advertises models A and C", models_c == sorted([MODEL_A, MODEL_C]), models_c)
    pace()
    s, raw = call("GET", "/v1/models", key)
    ids = sorted(m.get("id") for m in js(raw).get("data", []))
    check("/v1/models lists models A, B and C once", s == 200 and ids == sorted([MODEL_A, MODEL_B, MODEL_C]), (s, ids))
    gc = generations(MOCK_C)
    out = [chat(key, MODEL_C) for _ in range(REQUESTS)]
    dc = served(gc, generations(MOCK_C), MODEL_C)
    check(f"model C: {REQUESTS} requests answered, every one by node C's Ollama",
          all(s == 200 and t.strip() for s, t in out) and dc == REQUESTS, (out, dc))
    ga, gb, gc = generations(MOCK_A), generations(MOCK_B), generations(MOCK_C)
    out = [chat(key, MODEL_A) for _ in range(REQUESTS * 2)]
    d = [served(g0, g1(), MODEL_A) for g0, g1 in ((ga, lambda: generations(MOCK_A)), (gb, lambda: generations(MOCK_B)),
                                                  (gc, lambda: generations(MOCK_C)))]
    check(f"model A: {REQUESTS * 2} requests answered, by the three nodes' Ollamas together",
          all(s == 200 and t.strip() for s, t in out) and sum(d) == REQUESTS * 2, (out, d))
    print(f"INFO model A served by node A {d[0]}x, node B {d[1]}x, node C {d[2]}x", flush=True)


def main() -> int:
    if not ADMIN:
        print("GATEWAY_ADMIN_KEY is required", file=sys.stderr)
        return 2
    print(f"multi-node smoke, phase {PHASE}", flush=True)
    s, raw = call("GET", "/health")
    check("gateway health", s == 200, raw)
    kid = ""
    try:
        s, raw = call("POST", "/v1/admin/keys", ADMIN, {"name": "smoke-multi-" + PHASE, "monthly_token_cap": 100000})
        k = js(raw)
        uk, kid = k.get("key") or "", k.get("id") or ""
        check("admin creates user key", s in (200, 201) and uk and kid, s)
        if uk:
            {"both": phase_both, "b-ollama-down": phase_b_ollama_down,
             "b-node-down": phase_b_node_down, "b-back": phase_b_back,
             "overload": phase_overload, "three-nodes": phase_three_nodes}[PHASE](uk)
    finally:
        if kid:
            s, _ = call("DELETE", f"/v1/admin/keys/{kid}", ADMIN)
            check("smoke API key revoked", s == 200, s)
    print(f"{sum(smoke.results)}/{len(smoke.results)} checks passed")
    return 0 if all(smoke.results) else 1


if __name__ == "__main__":
    sys.exit(main())
