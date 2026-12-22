#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_own_score_e2e.sh
# Purpose: end-to-end check of NBS-45, NBS-46 and NBS-52 with a real gateway, two real nodes and a real model. One helper stands
#          between node and model server: `nexus-runtime serve` lists models with an empty digest, which a node cannot
#          route, so a loopback relay fills in the model file's real SHA-256 and passes everything else through. Both
#          nodes serve the same model; one owner opts in to scoring it with `p2pbench own`:
#          1. before any score, a chat with a minimum score is refused (503, reason no_card for both nodes);
#          2. `p2pbench own` runs real GSM8K questions, signs the result and writes the bundle; the node sends it to the
#             gateway without a restart;
#          3. a floor the model meets is answered by the scored node, every time; a floor above its score is refused;
#             a chat without a floor still works;
#          4. the server for host scores that the owner named got the signed card and result; `p2pbench hosts pull` brings
#             both back byte for byte, and `nexus-bench host check` judges them by the same rule;
#          5. a chat job that arrives during another scoring run stops that run, and nothing is left behind.
# Inputs (environment): NBS_ENGINE (nexus-engine checkout with built nexus-bench), NBS_PACK (verified gsm8k pack),
#          NBS_MODEL_FILE (the GGUF), NBS_MODEL (tag), NBS_ENDPOINT (http://127.0.0.1:port of a server that has this
#          model loaded, OpenAI and Ollama routes, for example `nexus-runtime serve`), GATEWAY_BIN, P2PNODE_BIN,
#          P2PBENCH_BIN; optional NBS_LIMIT (questions, default 6; enough that the
#          model gets at least one wrong, or no floor lies above its score), NBS_HOST_SOURCE (address of a real server
#          that keeps host scores; default: a small stand-in on loopback).
# Privileges: normal user (p2pbench refuses root). Network: loopback only. CPU only when the model server is.
# Security: throw-away keys from a CSPRNG in an owner-only temporary folder that is removed on exit; set -euo pipefail;
#          no secret is printed (CWE-532).
# Exit codes: 0 pass; anything else = the check that failed is the last line.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${NBS_MODEL_FILE:?}" "${NBS_MODEL:?}" "${NBS_ENDPOINT:?}"
: "${GATEWAY_BIN:?}" "${P2PNODE_BIN:?}" "${P2PBENCH_BIN:?}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
LIMIT="${NBS_LIMIT:-6}"
umask 077
W="$(mktemp -d)"; PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; for f in "$W"/*.log; do echo "--- $(basename "$f")"; grep -v 'scheduler/explain' "$f" | tail -n 15; done; exit 1; }
BASE=$((20000 + RANDOM % 20000)); GW="http://127.0.0.1:$BASE"
ADMIN="$(openssl rand -hex 24)"; ENROLL="$(openssl rand -hex 24)"; SIGNING="$(openssl rand -hex 24)"
call() { curl -sS --noproxy '*' -m 120 "$@"; }
env -i PATH="$PATH" HOME="$W" GATEWAY_ID=own-score-e2e GATEWAY_LISTEN="127.0.0.1:$BASE" GATEWAY_NODE_LISTEN="127.0.0.1:$((BASE + 1))" \
  GATEWAY_NODE_KEY_FILE="$W/gw-node.key" GATEWAY_NODE_PUBKEY_FILE="$W/gw-node.pub" GATEWAY_ADMIN_KEY="$ADMIN" \
  GATEWAY_ENROLL_TOKEN="$ENROLL" GATEWAY_SIGNING_KEY="$SIGNING" GATEWAY_STATE_FILE="$W/state.json" \
  GATEWAY_ATTACHMENT_DIR="$W/attachments" GATEWAY_WORKSPACE_DIR="$W/workspaces" GATEWAY_BENCH_HOSTS=on \
  "$GATEWAY_BIN" >"$W/gateway.log" 2>&1 & PIDS+=($!)
for _ in $(seq 50); do call -f "$GW/health" >/dev/null 2>&1 && break; sleep 0.2; done
call -f "$GW/health" >/dev/null || fail "gateway did not start"
printf '%s' "$ENROLL" >"$W/enroll"
GID="own-score-e2e"
# The relay described in the header. SECURITY: loopback only, one fixed upstream, only paths under /api/ (CWE-918).
cat >"$W/relay.py" <<'PY'
import hashlib, http.server, json, sys, urllib.request
port, up, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
with open(path, "rb") as f: DIGEST = hashlib.file_digest(f, "sha256").hexdigest()
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback: never through a proxy
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def relay(self, body=None):
        if not self.path.startswith("/api/"): return self.send_error(404)
        req = urllib.request.Request(up + self.path, data=body, method=self.command, headers={"Content-Type": "application/json"})
        try: r = OPEN.open(req, timeout=120)
        except urllib.error.HTTPError as e: r = e
        self.send_response(r.status); self.send_header("Content-Type", r.headers.get("Content-Type", "application/json"))
        self.send_header("Connection", "close"); self.end_headers()
        if self.path in ("/api/tags", "/api/ps") and r.status == 200:
            d = json.load(r)
            for m in d.get("models", []): m["digest"] = m.get("digest") or DIGEST
            self.wfile.write(json.dumps(d).encode()); return
        while chunk := r.read1(65536): self.wfile.write(chunk); self.wfile.flush()
    def do_GET(self): self.relay()
    def do_POST(self): self.relay(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)))
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
python3 -I "$W/relay.py" $((BASE + 4)) "$NBS_ENDPOINT" "$NBS_MODEL_FILE" >"$W/relay.log" 2>&1 & PIDS+=($!)
RELAY="http://127.0.0.1:$((BASE + 4))"
for _ in $(seq 50); do call -f "$RELAY/api/tags" >/dev/null 2>&1 && break; sleep 0.2; done
# node NAME PORT: a real node on the model server; only "scored" is told about a bundle.
node() {
  python3 -I - "$W" "$1" "$2" "$BASE" "$GID" "$RELAY" "$NBS_MODEL" <<'PY'
import json, sys
w, name, port, base, gid, ep, model = sys.argv[1:]
c = {"node_name": name, "gateway_url": f"http://127.0.0.1:{int(base) + 1}", "gateway_id": gid,
     "gateway_public_key_hex": open(f"{w}/gw-node.pub").read().strip(), "identity_key_file": f"{w}/{name}.key",
     "enroll_token_file": f"{w}/enroll", "ollama_url": ep, "allowed_models": [model], "status_listen": f"127.0.0.1:{port}",
     "max_cpu_util_pct": 100, "max_ram_util_pct": 100, "workspace_root": f"{w}/ws-{name}"}
if name == "scored":
    c["bench_host_cards"] = {model: "bundle.json"}
json.dump(c, open(f"{w}/{name}.json", "w"))
PY
  "$P2PNODE_BIN" --config "$W/$1.json" >"$W/$1.log" 2>&1 & PIDS+=($!)
}
node scored $((BASE + 2)); node plain $((BASE + 3))
# A stand-in for a server that keeps host scores (docs/features/host-score-sources.md). It checks nothing on purpose:
# the reader has to. SECURITY: loopback only; records stay in memory, bodies are capped (CWE-400).
SOURCE="${NBS_HOST_SOURCE:-}"
if [[ -z "$SOURCE" ]]; then
  cat >"$W/source.py" <<'PY'
import http.server, json, sys, urllib.parse
CARDS, RESULTS = [], []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, value):
        b = json.dumps(value).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)))
        new = [(CARDS, t) for t in [b.get("card")] if t] + [(RESULTS, t) for t in b.get("results", [])]
        kept = [store.append(t) for store, t in new if t not in store]
        self.reply(201, {"kept": len(kept), "known": len(new) - len(kept)})
    def do_GET(self):
        model = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("model", [""])[0]
        pick = lambda store: [t for t in store if json.loads(t)["model_cid"] == model]
        self.reply(200, {"model_cid": model, "cards": pick(CARDS), "results": pick(RESULTS)})
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
  python3 -I "$W/source.py" $((BASE + 5)) >"$W/source.log" 2>&1 & PIDS+=($!)
  SOURCE="http://127.0.0.1:$((BASE + 5))"
  for _ in $(seq 50); do call -f "$SOURCE/v1/bench/hosts" >/dev/null 2>&1 && break; sleep 0.2; done
fi
chat() { # chat MIN_SCORE_JSON|none -> "<status> <body>"
  python3 -I - "$1" "$NBS_MODEL" >"$W/body" <<'PY'
import json, sys
b = {"model": sys.argv[2], "max_tokens": 8, "messages": [{"role": "user", "content": "Say hi."}]}
if sys.argv[1] != "none": b["requirements"] = {"min_score": json.loads(sys.argv[1])}
print(json.dumps(b))
PY
  call -w '\n%{http_code}' -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' --data-binary "@$W/body" "$GW/v1/chat/completions"
}
explain() { call -H "Authorization: Bearer $ADMIN" -d '{"model":"'"$NBS_MODEL"'","min_score":'"$1"'}' "$GW/v1/admin/scheduler/explain"; }
LOW='{"benchmark":"gsm8k","min":0.01,"min_items":'"$LIMIT"'}'; HIGH='{"benchmark":"gsm8k","min":1,"min_items":'"$LIMIT"'}'
for _ in $(seq "${NBS_WAIT:-60}"); do
  explain "$LOW" >"$W/x"
  if [[ "$(grep -o no_card "$W/x" | wc -l)" == 2 ]]; then break; fi
  sleep 0.5
done
R="$(chat "$LOW")"; [[ "$R" == *"no_card: 2"*503 ]] || { head -c 1500 "$W/x"; fail "before scoring: $R"; }
echo "before any score: refused, no_card: 2"
printf "{}" >"$W/empty.json"  # nexus-bench makes the key pair on first use, before it refuses the empty record
"$NBS_ENGINE/target/debug/nexus-bench" sign-result "$W/empty.json" --key-dir "$W/key" --out "$W/none" >/dev/null 2>&1 || true
test -f "$W/key/bench-ed25519.pk8" || fail "no benchmark key"
mkdir "$W/packs" "$W/scratch" "$W/records"; ln -s "$NBS_PACK" "$W/packs/gsm8k"
own() { # own TIER: one round of p2pbench own with real questions
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" \
    NBS_KEY_DIR="$W/key" NBS_LIMIT="$LIMIT" "$P2PBENCH_BIN" own --once --model "$NBS_MODEL" --model-file "$NBS_MODEL_FILE" \
    --suite gsm8k --tier "$1" --key "$W/key/bench-ed25519.pk8" --node-status "http://127.0.0.1:$((BASE + 2))" \
    --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" --scratch "$W/scratch" --records "$W/records" \
    --out "$W/bundle.json" --floor-mb 1024 --idle-for 1s --max-cpu 100 --source "$SOURCE" \
    --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT
}
own quick 2>"$W/own.log" || fail "p2pbench own"
test -s "$W/bundle.json" && test -z "$(ls -A "$W/scratch")" || fail "no bundle, or files kept"
for _ in $(seq 100); do explain "$LOW" >"$W/x"; grep -q '"candidates":\[{' "$W/x" && break; sleep 1; done
python3 -I - "$W" "$LIMIT" <<'PY' || fail "explanation"
import json, sys
w, limit = sys.argv[1], int(sys.argv[2])
x = json.load(open(f"{w}/x")); b = json.load(open(f"{w}/bundle.json")); r = json.loads(b["results"][0])
assert len(x["candidates"]) == 1, x
if r["value_micro"] >= 1_000_000:  # then no floor lies above the score, and the refusal below can't be checked
    sys.exit("the model answered every question: use a larger NBS_LIMIT")
s = json.dumps(x["candidates"][0])
assert "scored" in s and f'"value": {r["value_micro"] / 1e6:g}' in s and r["n_items"] == limit, (s, r["value_micro"])
print(f'real score of {b["model"]}: {r["value_micro"] / 1e6:.2f} on {limit} questions, hardware {r["hardware"]}')
PY
for _ in 1 2 3; do
  R="$(chat "$LOW")"; [[ "$R" == *200 ]] || fail "floor met: $R"
done
# The explanation showed one candidate; the job counters show who really answered.
jobs() { call "http://127.0.0.1:$1/status" | python3 -I -c 'import json,sys; print(sum(json.load(sys.stdin)["counters"].values()))'; }
[[ "$(jobs $((BASE + 2)))" -ge 3 && "$(jobs $((BASE + 3)))" == 0 ]] || fail "the node without a score got a job"
echo "floor met: three answers, all from the scored node"
R="$(chat "$HIGH")"; [[ "$R" == *"below_minimum: 1, no_card: 1"*503 ]] || fail "floor above the score: $R"
echo "floor above the score: refused, below_minimum: 1, no_card: 1"
R="$(chat none)"; [[ "$R" == *200 ]] || fail "no floor: $R"
# NBS-52: the scorer sent card and result to the named source. They come back unchanged and pass or fail the same floors.
grep -q "scores sent to $SOURCE" "$W/own.log" || fail "the scores were not sent to the source"
CID="$(python3 -I -c 'import json,sys; print(json.loads(json.load(open(sys.argv[1]))["card"])["model_cid"])' "$W/bundle.json")"
"$P2PBENCH_BIN" hosts pull --source "$SOURCE" --out "$W/pulled" --model "$CID" >"$W/pull.log" 2>&1 || fail "hosts pull"
python3 -I - "$W" <<'PY' || fail "other records came back"
import json, pathlib, sys
w = pathlib.Path(sys.argv[1]); b = json.loads((w / "bundle.json").read_text())
got = sorted(p.read_text() for p in (w / "pulled").glob("*.json"))
sys.exit(got != sorted([b["card"], *b["results"]]))
PY
judge() { "$NBS_ENGINE/target/debug/nexus-bench" host check "$W/pulled" --model "$CID" --benchmark gsm8k --min "$1" --min-items "$LIMIT"; }
judge 0.01 >"$W/judge.log" 2>&1 || fail "the pulled score does not count"
if judge 1 >"$W/judge.log" 2>&1; then fail "the pulled score passes a floor above it"; fi
grep -q below_minimum "$W/judge.log" || fail "another reason than below_minimum"
echo "host score source: card and result sent by the scorer, fetched and verified; floor met, floor above refused"
# Another tier makes the score due again; a job for the node must stop that run.
own standard 2>"$W/own2.log" & OWN=$!; PIDS+=("$OWN")
for _ in $(seq 100); do [[ -n "$(ls -A "$W/scratch")" ]] && break; sleep 1; done
[[ -n "$(ls -A "$W/scratch")" ]] || fail "the second run did not start"
R="$(chat "$LOW")"; [[ "$R" == *200 ]] || fail "chat during scoring: $R"
for _ in $(seq 40); do [[ -z "$(ls -A "$W/scratch")" ]] && break; sleep 1; done
[[ -z "$(ls -A "$W/scratch")" ]] || fail "the run did not stop for the job"
if pgrep -u "$(id -u)" -f "nbs_adapters.py run" >/dev/null; then fail "a stopped run left a process"; fi
if grep -q 'scored with' "$W/own2.log"; then fail "a stopped run was counted"; fi
kill "$OWN"; wait "$OWN" || true
echo "a job during scoring stopped the run, nothing left behind"
echo "own-model scoring end to end: PASS"
