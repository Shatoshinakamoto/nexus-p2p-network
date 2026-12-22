#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_provider_e2e.sh
# Purpose: end-to-end check of NBS-15 + NBS-16 + NBS-17 + NBS-18: a real Go gateway with GATEWAY_BENCH=on (durable signed
#          queue file, result folder, random assignment, signed adverts REQUIRED), a submitter key queueing a real
#          model's GSM8K job, and `p2pbench once` posting a signed capability advert with its result-signing key,
#          claiming the job, running the NEXUS adapters against a served model, uploading the signed result record
#          (accepted only because it is signed with the advertised key), and keeping nothing. Then: automatic Quick
#          jobs follow the catalog posting time; restart the gateway and check the queue file replays (with the
#          lease bound to the node key); the owner downloads the record and `nexus-bench verify --require-pq`
#          accepts it. NBS-18: every shard is sampled (GATEWAY_BENCH_VERIFY_PERMILLE=1000), the first provider never
#          gets its own re-run, a second provider with its own keys re-runs the same items, the two real records
#          agree item by item, the job ends `done`, and both providers earn one verified-shard credit.
# Inputs (environment): NBS_ENGINE (nexus-engine checkout with target/debug/nexus-bench and scripts/bench), NBS_PACK
#          (a verified gsm8k pack folder), NBS_ENDPOINT, NBS_MODEL, NBS_MODEL_CID, GATEWAY_BIN, P2PBENCH_BIN.
# Security: loopback only (127.0.0.1); throw-away keys made with a CSPRNG (openssl rand); temporary folder removed on
#          exit; set -euo pipefail; no secrets printed.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${NBS_ENDPOINT:?}" "${NBS_MODEL:?}" "${NBS_MODEL_CID:?}" "${GATEWAY_BIN:?}" "${P2PBENCH_BIN:?}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d)"; GW_PID=""
cleanup() { [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
PORT=$((20000 + RANDOM % 20000))
ADMIN="$(openssl rand -hex 24)"
start_gw() {
  env -i PATH="$PATH" HOME="$W" GATEWAY_LISTEN="127.0.0.1:$PORT" GATEWAY_ADMIN_KEY="$ADMIN" \
    GATEWAY_ENROLL_TOKEN="$(openssl rand -hex 24)" GATEWAY_SIGNING_KEY="$(openssl rand -hex 24)" \
    GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/attachments" GATEWAY_WORKSPACE_DIR="$W/workspaces" GATEWAY_BENCH=on GATEWAY_BENCH_QUEUE_FILE="$W/queue.jsonl" \
    GATEWAY_BENCH_KEY_FILE="$W/queue-key.hex" GATEWAY_BENCH_RESULTS_DIR="$W/results" \
    GATEWAY_BENCH_ADVERTS=required GATEWAY_BENCH_ASSIGN=random GATEWAY_BENCH_VERIFY_PERMILLE=1000 \
    "$GATEWAY_BIN" >>"$W/gateway.log" 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 50); do curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "gateway did not start"; tail -n 20 "$W/gateway.log"; exit 1
}
start_gw
mk_key() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"'"$1"'"}' "http://127.0.0.1:$PORT/v1/admin/keys" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["key"])'; }
SUB="$(mk_key submitter)"; PROV="$(mk_key provider)"; PROV2="$(mk_key provider2)"
umask 077; printf '%s\n' "$PROV" > "$W/provider.key"; printf '%s\n' "$PROV2" > "$W/provider2.key"
JOB="$(curl -fsS -H "Authorization: Bearer $SUB" -H 'Content-Type: application/json' \
  -d '{"model_cid":"'"$NBS_MODEL_CID"'","suite":"gsm8k","shards":1,"needs":{"disk_mb":500,"ram_mb":1000,"modality":"text"}}' \
  "http://127.0.0.1:$PORT/v1/bench/jobs" | python3 -I -c 'import json,sys; j=json.load(sys.stdin); assert j["state"]=="queued"; print(j["id"])')"
mkdir -p "$W/packs" "$W/scratch"; ln -s "$NBS_PACK" "$W/packs/gsm8k"
# The provider's result-signing key (nexus-bench creates it owner-only on first use; the empty record is refused on
# purpose, after the key exists). p2pbench signs its adverts with the same key.
printf '{}' > "$W/empty.json"
"$NBS_ENGINE/target/debug/nexus-bench" sign-result "$W/empty.json" --key-dir "$W/provkey" --out "$W/none.json" \
  >/dev/null 2>&1 || true
"$NBS_ENGINE/target/debug/nexus-bench" sign-result "$W/empty.json" --key-dir "$W/provkey2" --out "$W/none.json" \
  >/dev/null 2>&1 || true
test -f "$W/provkey/bench-ed25519.pk8" && test -f "$W/provkey2/bench-ed25519.pk8"
# Without an advert the gateway refuses claims (GATEWAY_BENCH_ADVERTS=required).
if "$P2PBENCH_BIN" once --gateway "http://127.0.0.1:$PORT" --key-file "$W/provider.key" --scratch "$W/scratch" \
     --floor-mb 1024 --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" 2>"$W/p0.log"; then
  echo "claim without advert was accepted"; exit 1; fi
grep -q "HTTP 403" "$W/p0.log"
# A provider that asks for more disk than it has gets nothing (floor larger than the free space).
if "$P2PBENCH_BIN" once --gateway "http://127.0.0.1:$PORT" --key-file "$W/provider.key" --scratch "$W/scratch" \
     --floor-mb 999999999 --advert-key "$W/provkey/bench-ed25519.pk8" \
     --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" 2>"$W/p1.log"; then :; fi
curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB" | python3 -I -c 'import json,sys; j=json.load(sys.stdin); assert j["state"]=="queued", j'
# The real run.
NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" \
NBS_KEY_DIR="$W/provkey" NBS_LIMIT=2 \
  "$P2PBENCH_BIN" once --gateway "http://127.0.0.1:$PORT" --key-file "$W/provider.key" --scratch "$W/scratch" \
  --floor-mb 1024 --upload --heartbeat 5s --advert-key "$W/provkey/bench-ed25519.pk8" --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL \
  --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT 2>"$W/p2.log" || { cat "$W/p2.log"; exit 1; }
test -z "$(ls -A "$W/scratch")" || { echo "provider kept files: $(ls -A "$W/scratch")"; exit 1; }
# NBS-18: the shard was sampled, so the job waits for a re-run; the first provider is never given its own re-run.
curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB" | python3 -I -c 'import json,sys; j=json.load(sys.stdin); assert j["state"]=="verifying", j'
NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" \
NBS_KEY_DIR="$W/provkey" NBS_LIMIT=2 \
  "$P2PBENCH_BIN" once --gateway "http://127.0.0.1:$PORT" --key-file "$W/provider.key" --scratch "$W/scratch" \
  --floor-mb 1024 --advert-key "$W/provkey/bench-ed25519.pk8" --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL \
  --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT 2>"$W/p3.log" || true
grep -q "submitted" "$W/p3.log" && { echo "first provider ran its own re-run"; exit 1; }
# A second provider (own API key, own result-signing key) re-runs the same items; no --upload: the lease requires it.
NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" \
NBS_KEY_DIR="$W/provkey2" NBS_LIMIT=2 \
  "$P2PBENCH_BIN" once --gateway "http://127.0.0.1:$PORT" --key-file "$W/provider2.key" --scratch "$W/scratch" \
  --floor-mb 1024 --heartbeat 5s --advert-key "$W/provkey2/bench-ed25519.pk8" --runner "$REPO/scripts/bench/p2pbench-nexus-runner.sh" \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL \
  --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT 2>"$W/p4.log" || { cat "$W/p4.log"; exit 1; }
test -z "$(ls -A "$W/scratch")" || { echo "provider 2 kept files: $(ls -A "$W/scratch")"; exit 1; }
curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB" | python3 -I -c '
import json,sys; j=json.load(sys.stdin); v=j["verification"]
assert j["state"]=="done" and v["verdicts"].get("verified")==1 and v["reruns"]==1, j
print("verification:", j["state"], v["verdicts"])'
for K in "$PROV" "$PROV2"; do
  curl -fsS -H "Authorization: Bearer $K" "http://127.0.0.1:$PORT/v1/bench/providers/me" | python3 -I -c '
import json,sys; s=json.load(sys.stdin); assert s["verified_shards"]==1 and s["strikes"]==0, s'
done
echo "both providers credited one verified shard"
# Automatic Quick jobs (NBS-16): a full admin key queues them in catalog posting-time order for the publisher.
SUB_ID="$(curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/adverts" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["key_id"])')"
POSTED="$(python3 -I -c 'import time; print(int(time.time()*1000) - 3600000)')"
curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"model_cid":"'"$NBS_MODEL_CID"'","publisher_key_id":"'"$SUB_ID"'","posted_at":'"$POSTED"',"model_bytes":397807936,"modality":"text"}' \
  "http://127.0.0.1:$PORT/v1/bench/auto" | python3 -I -c '
import json,sys; a=json.load(sys.stdin); q=a["queued"]
assert len(q)==5 and all(j["tier"]=="quick" and j["order_at"]=='"$POSTED"' for j in q), a
print("automatic Quick jobs:", ",".join(j["suite"] for j in q), "needs", a["needs"])'
# Restart the gateway: the queue file replays and the job is still done (verified).
kill "$GW_PID"; wait "$GW_PID" 2>/dev/null || true; GW_PID=""; start_gw
curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB" | python3 -I -c 'import json,sys; j=json.load(sys.stdin); assert j["state"]=="done", j; print("job state after restart:", j["state"])'
mkdir -p "$W/rec"
curl -fsS -H "Authorization: Bearer $SUB" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB/shards/0/result" > "$W/rec/gsm8k.json"
if curl -fsS -H "Authorization: Bearer $PROV" "http://127.0.0.1:$PORT/v1/bench/jobs/$JOB/shards/0/result" >/dev/null 2>&1; then
  echo "provider read the owner's result"; exit 1; fi
"$NBS_ENGINE/target/debug/nexus-bench" verify "$W/rec" --require-pq >/dev/null
"$NBS_ENGINE/target/debug/nexus-bench" score "$W/rec" --rounds 50 | python3 -I -c '
import json,sys; s=json.load(sys.stdin); (r,)=s["reports"]; b=r["benchmarks"][0]
assert b["benchmark"]=="gsm8k" and b["provenance"]=="N1" and b["usage"]["hardware"]=="cpu-provider", b
print("downloaded record scores:", b["benchmark"], b["value"], b["provenance"])'
grep -q "replayed" "$W/gateway.log"
# The lease in the signed queue file is bound to the node key that signed the record (NBS-16).
python3 -I - "$W/queue.jsonl" "$W/rec/gsm8k.json" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1])]
node = [l["node"] for l in lines if l["op"] == "lease" and l.get("shard", 0) == 0]
rec = json.load(open(sys.argv[2]))
assert node and node[-1] == rec["sig"]["public_key"], (node, rec["sig"]["public_key"])
print("lease bound to node key", node[-1][:16] + "...")
PY
echo "Provider end-to-end: PASS"
