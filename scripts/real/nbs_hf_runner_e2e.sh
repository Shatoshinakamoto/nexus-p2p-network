#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_hf_runner_e2e.sh
# Purpose: end-to-end check of NBS-39 + NBS-41 with a real Hugging Face model and no stand-ins: a developer key asks a
#          real gateway for GSM8K on a small public model (POST /v1/bench/hf, tier standard = 4 shards); a provider
#          without a benchmark pack declines and is counted in `refusals`; a second provider downloads the pinned model
#          from huggingface.co for each shard, serves it with the native nexus-runtime
#          (scripts/bench/p2pbench-nexus-hf-runner.sh), signs and uploads the record and keeps nothing. Then the JSON
#          answer must hold one score per shard and the combined score, equal to the mean over the downloaded records;
#          the parts must add up to the whole job; and the answer must be the same after a gateway restart. That the
#          parts share no question is a unit test in nexus-engine (scripts/bench/test_nbs_adapters.py), because records
#          hold scores, not question ids.
# Inputs (environment): NBS_ENGINE (nexus-engine checkout with built nexus-bench and nexus-runtime), NBS_PACK (verified
#          gsm8k pack folder), GATEWAY_BIN, P2PBENCH_BIN; optional NBS_HF_REPO, NBS_LIMIT (items of the whole job,
#          default 8). HTTPS_PROXY / SSL_CERT_FILE are handed to the gateway and p2pbench when set.
# Privileges: normal user (p2pbench refuses root). Network: huggingface.co and its CDN only, no token.
# Security: servers listen on 127.0.0.1 only; throw-away keys from a CSPRNG; owner-only temporary folder removed on
#          exit; set -euo pipefail; no secret and no proxy address is printed (CWE-532); CPU only.
# Exit codes: 0 pass; anything else = the check that failed is the last line.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${GATEWAY_BIN:?}" "${P2PBENCH_BIN:?}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
HF_REPO="${NBS_HF_REPO:-HuggingFaceTB/SmolLM2-135M-Instruct}"
LIMIT="${NBS_LIMIT:-8}"
umask 077
W="$(mktemp -d)"; GW_PID=""
cleanup() { [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
PORT=$((20000 + RANDOM % 20000)); GW="http://127.0.0.1:$PORT"
ADMIN="$(openssl rand -hex 24)"; ENROLL="$(openssl rand -hex 24)"; SIGNING="$(openssl rand -hex 24)"
call() { curl -fsS --noproxy '*' -m 60 "$@"; }
start_gw() {
  env -i PATH="$PATH" HOME="$W" ${HTTPS_PROXY:+HTTPS_PROXY="$HTTPS_PROXY"} ${SSL_CERT_FILE:+SSL_CERT_FILE="$SSL_CERT_FILE"} \
    GATEWAY_LISTEN="127.0.0.1:$PORT" GATEWAY_ADMIN_KEY="$ADMIN" GATEWAY_ENROLL_TOKEN="$ENROLL" \
    GATEWAY_SIGNING_KEY="$SIGNING" GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/attachments" \
    GATEWAY_WORKSPACE_DIR="$W/workspaces" GATEWAY_BENCH=on GATEWAY_BENCH_HF=on GATEWAY_BENCH_ASSIGN=random \
    GATEWAY_BENCH_QUEUE_FILE="$W/queue.jsonl" GATEWAY_BENCH_KEY_FILE="$W/queue-key.hex" \
    GATEWAY_BENCH_RESULTS_DIR="$W/results" GATEWAY_BENCH_ADVERTS=required \
    "$GATEWAY_BIN" >>"$W/gateway.log" 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 50); do call "$GW/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "gateway did not start"; tail -n 20 "$W/gateway.log"; exit 1
}
start_gw
mk_key() { call -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"name":"'"$1"'"}' \
  "$GW/v1/admin/keys" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["key"])'; }
DEV="$(mk_key developer)"
mkdir "$W/packs" "$W/nopacks" "$W/scratch"; ln -s "$NBS_PACK" "$W/packs/gsm8k"
printf '{}' > "$W/empty.json"
for P in p1 p2; do
  mk_key "$P" > "$W/$P.key"
  # Makes the result-signing key; the empty record itself is refused on purpose.
  "$NBS_ENGINE/target/debug/nexus-bench" sign-result "$W/empty.json" --key-dir "$W/$P" --out "$W/none.json" >/dev/null 2>&1 || true
  test -f "$W/$P/bench-ed25519.pk8"
done
ask() { call -H "Authorization: Bearer $DEV" -d '{"repo":"'"$HF_REPO"'","suite":"gsm8k","tier":"standard"}' "$GW/v1/bench/hf"; }
ask > "$W/a0.json"
JOB="$(python3 -I - "$W/a0.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["format"] == "nexus-bench-api-v1" and a["status"] == "queued" and a["score"] is None, a
assert a["shards"] == {"total": 4, "finished": 0} and len(a["revision"]) == 40, a
print("asked for", a["repo"], "at", a["revision"][:12], file=sys.stderr)
print(a["job"])
PY
)"
# provider NAME PACKROOT: one claim, download, run and upload with that provider's own keys.
provider() {
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$2" NBS_KEY_DIR="$W/$1" NBS_LIMIT="$LIMIT" NBS_HARDWARE=cpu-e2e \
    "$P2PBENCH_BIN" once --gateway "$GW" --key-file "$W/$1.key" --scratch "$W/scratch" --floor-mb 1024 \
    --heartbeat 5s --advert-key "$W/$1/bench-ed25519.pk8" --runner "$REPO/scripts/bench/p2pbench-nexus-hf-runner.sh" \
    --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT --pass-env NBS_HARDWARE
}
clean() {
  test -z "$(ls -A "$W/scratch")" || { echo "the provider kept files"; exit 1; }
  if pgrep -u "$(id -u)" -f "models-dir $W/scratch" >/dev/null; then echo "a model server was left running"; exit 1; fi
}
provider p1 "$W/nopacks" 2>"$W/p1.log" || true
clean
call -H "Authorization: Bearer $DEV" "$GW/v1/bench/hf/$JOB" | python3 -I -c '
import json,sys; a=json.load(sys.stdin); assert a["refusals"]==1 and a["shards"]["finished"]==0, a
print("provider without a pack declined, refusals:", a["refusals"])' || { cat "$W/p1.log"; exit 1; }
for n in 1 2 3 4; do
  provider p2 "$W/packs" 2>"$W/p2.log" || { cat "$W/p2.log"; exit 1; }
  clean
  echo "shard run $n finished, nothing kept"
done
call -H "Authorization: Bearer $DEV" "$GW/v1/bench/hf/$JOB" > "$W/a1.json"
mkdir "$W/rec"
for s in 0 1 2 3; do
  call -H "Authorization: Bearer $DEV" "$GW/v1/bench/jobs/$JOB/shards/$s/result" > "$W/rec/$s.json"
done
"$NBS_ENGINE/target/debug/nexus-bench" verify "$W/rec" --require-pq >/dev/null
kill "$GW_PID"; wait "$GW_PID" 2>/dev/null || true; GW_PID=""; start_gw
call -H "Authorization: Bearer $DEV" "$GW/v1/bench/hf/$JOB" > "$W/a2.json"
python3 -I - "$W" "$LIMIT" <<'PY'
import json, sys
w, limit = sys.argv[1], int(sys.argv[2])
a = json.load(open(f"{w}/a1.json"))
recs = [json.load(open(f"{w}/rec/{s}.json")) for s in range(4)]
assert a["status"] in ("submitted", "done") and a["shards"] == {"total": 4, "finished": 4}, a
assert [r["score_status"] for r in a["results"]] == ["ok"] * 4, a["results"]
for r, rec in zip(sorted(a["results"], key=lambda r: r["shard"]), recs):
    assert r["signer_key"] == rec["sig"]["public_key"] and r["score"]["hardware"] == "cpu-e2e", r
    assert r["score"]["value_micro"] == rec["value_micro"] and r["score"]["post_quantum"] is True, r
    assert rec["model_cid"] == a["model_cid"], rec["model_cid"]
items = [v for rec in recs for v in rec["item_scores_micro"]]
assert len(items) == limit, ("the parts do not add up to the whole job", len(items))
mean = sum(items) / limit
assert a["score"]["n_items"] == limit and abs(a["score"]["value_micro"] - mean) <= 1, (a["score"], mean)
b = json.load(open(f"{w}/a2.json"))
for k in ("repo", "revision", "files", "model_cid", "score", "results", "shards"):
    assert a[k] == b[k], ("changed after restart", k)
print("model as recorded:", recs[0]["model_name"])
print("score per shard:", [r["score"]["value_micro"] for r in a["results"]])
print("combined score:", json.dumps(a["score"]))
print("same answer after a gateway restart")
PY
echo "Hugging Face benchmark end-to-end: PASS"
