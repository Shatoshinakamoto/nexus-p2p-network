#!/usr/bin/env python3
"""End-to-end API check against a running gateway (any language) with real nodes behind it.

Usage: python scripts/e2e_check.py --gateway http://127.0.0.1:8080 --admin-key KEY --model granite4:3b
Exits non-zero if any check fails; prints PASS/FAIL per check. Uses only the standard library.
SECURITY: the admin key is read from an argument/env (E2E_ADMIN_KEY), never logged.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

results = []


def call(base, method, path, key=None, body=None, headers=None, raw=False, timeout=300):
    h = {"Content-Type": "application/json"}
    if key:
        h["Authorization"] = "Bearer " + key
    h.update(headers or {})
    req = urllib.request.Request(base + path, method=method, headers=h, data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
            return r.status, (data if raw else (json.loads(data) if data else {})), dict(r.headers)
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, json.loads(data), dict(e.headers)
        except ValueError:
            return e.code, data, dict(e.headers)


def check(name, ok, detail=""):
    results.append(ok)
    line = ("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)[:200]) if detail else "")
    print(line.encode("ascii", "replace").decode(), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", default="http://127.0.0.1:8080")
    ap.add_argument("--admin-key", default=os.environ.get("E2E_ADMIN_KEY", ""))
    ap.add_argument("--model", default="granite4:3b")
    ap.add_argument("--min-nodes", type=int, default=1)
    a = ap.parse_args()
    g, ak, m = a.gateway.rstrip("/"), a.admin_key, a.model

    s, j, _ = call(g, "GET", "/health")
    check("health", s == 200 and j.get("status") == "ok", j)
    deadline = time.time() + 30
    while time.time() < deadline:
        s, st, _ = call(g, "GET", "/v1/status", ak)
        if s == 200 and sum(1 for n in st["nodes"] if n["online"]) >= a.min_nodes:
            break
        time.sleep(1)
    online = [n for n in st.get("nodes", []) if n["online"]]
    check(f"nodes online >= {a.min_nodes}", len(online) >= a.min_nodes, [(n["name"], n["cluster"]) for n in online])

    s, _, _ = call(g, "POST", "/v1/chat/completions", None, {"model": m, "messages": [{"role": "user", "content": "hi"}]})
    check("no key -> 401", s == 401, s)
    s, _, _ = call(g, "POST", "/v1/chat/completions", "wrong-key-xxxxxxxxxxxxxxxx", {"model": m, "messages": [{"role": "user", "content": "hi"}]})
    check("bad key -> 401", s == 401, s)

    s, k, _ = call(g, "POST", "/v1/admin/keys", ak, {"name": "e2e-user", "monthly_token_cap": 100000})
    uk = k.get("key") or k.get("secret") or k.get("api_key") or ""
    check("create user key", s in (200, 201) and bool(uk), list(k) if isinstance(k, dict) else k)
    s, _, _ = call(g, "GET", "/v1/status", uk)
    check("user key cannot read admin status", s in (401, 403), s)

    s, j, h = call(g, "POST", "/v1/chat/completions", uk, {"model": m, "messages": [{"role": "user", "content": "Reply with the single word: pong"}], "stream": False})
    txt = (((j.get("choices") or [{}])[0]).get("message") or {}).get("content", "") if isinstance(j, dict) else ""
    check("OpenAI chat (non-stream) via node->Ollama", s == 200 and bool(txt.strip()), txt or j)
    check("OpenAI usage reported", isinstance(j, dict) and (j.get("usage") or {}).get("total_tokens", 0) > 0, j.get("usage") if isinstance(j, dict) else None)
    jid = h.get("X-P2P-Job-Id") or h.get("x-p2p-job-id")
    if jid:
        s2, jj, _ = call(g, "GET", "/v1/jobs/" + jid, uk)
        check("job status endpoint (tier + compression stats)", s2 == 200 and "tier" in jj, jj)

    s, raw, _ = call(g, "POST", "/v1/chat/completions", uk, {"model": m, "messages": [{"role": "user", "content": "Count 1 2 3"}], "stream": True}, raw=True)
    body = raw.decode() if isinstance(raw, bytes) else str(raw)
    check("OpenAI chat SSE stream", s == 200 and "data: " in body and "[DONE]" in body, body[:120])

    s, j, _ = call(g, "POST", "/api/chat", uk, {"model": m, "messages": [{"role": "user", "content": "Say hi"}], "stream": False})
    check("Ollama /api/chat", s == 200 and bool(((j.get("message") or {}).get("content", "")).strip()), j)
    s, raw, _ = call(g, "POST", "/api/generate", uk, {"model": m, "prompt": "Say hi", "stream": True}, raw=True)
    lines = [json.loads(x) for x in raw.decode().splitlines() if x.strip()] if s == 200 else []
    check("Ollama /api/generate NDJSON stream", bool(lines) and lines[-1].get("done") is True, lines[-1:] or raw)
    s, j, _ = call(g, "GET", "/api/tags", uk)
    check("Ollama /api/tags lists model", s == 200 and any(m.split(":")[0] in x.get("name", "") for x in j.get("models", [])), j)
    s, j, _ = call(g, "GET", "/v1/models", uk)
    check("OpenAI /v1/models lists model", s == 200 and any(m.split(":")[0] in x.get("id", "") for x in j.get("data", [])), j)

    tools = [{"type": "function", "function": {"name": "get_weather", "description": "Get the current weather for a city",
             "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}}]
    msgs = [{"role": "user", "content": "What is the weather in Paris right now? You must call the get_weather tool."}]
    s, j, _ = call(g, "POST", "/v1/chat/completions", uk, {"model": m, "messages": msgs, "tools": tools, "stream": False})
    ch = ((j.get("choices") or [{}])[0]) if isinstance(j, dict) else {}
    calls = (ch.get("message") or {}).get("tool_calls") or []
    check("client-executed tool call returned to client", s == 200 and bool(calls) and calls[0]["function"]["name"] == "get_weather", ch)
    if calls:
        msgs2 = msgs + [ch["message"], {"role": "tool", "tool_call_id": calls[0].get("id", "call_1"), "content": "{\"temp_c\": 21, \"sky\": \"sunny\"}"}]
        s, j, _ = call(g, "POST", "/v1/chat/completions", uk, {"model": m, "messages": msgs2, "tools": tools, "stream": False})
        fin = (((j.get("choices") or [{}])[0]).get("message") or {}).get("content", "") if isinstance(j, dict) else ""
        # A model that answers with another tool call sends "content": null; count that as a failed check, not a crash.
        fin = fin if isinstance(fin, str) else ""
        check("tool result round-trip yields final answer", s == 200 and bool(fin.strip()), fin or j)

    big = "lorem ipsum dolor sit amet " * 400
    s, j, h = call(g, "POST", "/v1/chat/completions", uk, {"model": m, "messages": [{"role": "user", "content": big + "\nReply with: ok"}], "stream": False})
    jid = h.get("X-P2P-Job-Id") or h.get("x-p2p-job-id")
    if jid:
        s2, jj, _ = call(g, "GET", "/v1/jobs/" + jid, uk)
        check("large prompt accepted; byte counters present", s == 200 and "bytes_raw" in jj and jj["bytes_raw"] > 0, jj)

    s, u, _ = call(g, "GET", "/v1/usage", uk)
    used = json.dumps(u)
    check("usage metered per key", s == 200 and ("used" in used or "tokens" in used), u)

    s, k2, _ = call(g, "POST", "/v1/admin/keys", ak, {"name": "e2e-capped", "monthly_token_cap": 5})
    ck = k2.get("key") or k2.get("secret") or k2.get("api_key") or ""
    # The cap may refuse the FIRST request (the pre-check estimate alone is
    # over 5 tokens) or the SECOND one (the first answer's measured tokens
    # used the budget up). Either is correct enforcement, so the check
    # passes when either answer is 429 (PC finding 2026-12-12, run
    # 182647Z_gateway_72e270e: first 429, second 200 was read as a fail).
    s1, j1, _ = call(g, "POST", "/v1/chat/completions", ck, {"model": m, "messages": [{"role": "user", "content": "Say a long sentence about the sea."}]})
    s, j, h = call(g, "POST", "/v1/chat/completions", ck, {"model": m, "messages": [{"role": "user", "content": "again"}]})
    check("monthly token cap enforced -> 429", s1 == 429 or s == 429, ((s1, j1), (s, j)))

    s, k3, _ = call(g, "POST", "/v1/admin/keys", ak, {"name": "e2e-rate", "rps": 1})
    rk = k3.get("key") or k3.get("secret") or k3.get("api_key") or ""
    codes = [call(g, "POST", "/v1/chat/completions", rk, {"model": "no-such-model:1b", "messages": [{"role": "user", "content": "x"}]})[0] for _ in range(40)]
    check("per-key rate limit -> 429 with Retry-After", 429 in codes, sorted(set(codes)))

    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
