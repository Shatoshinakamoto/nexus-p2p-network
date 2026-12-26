#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_fed_queue_e2e.sh
# Purpose: real check of one benchmark queue across a federation (NBS-27; docs/features/benchmark-queue.md,
#          "One queue across a federation"): a REAL hub and two REAL member gateways over TLS, the standard runner with a
#          real model, and the Rust tools as the judge:
#          1. a model is listed at both members. A job posted at gateway A, which has no free provider, is offered after a
#             minute. Gateway B queues it, one of its providers runs it and a second one checks it. A ends with the same
#             verified result, and B too;
#          2. the hub and gateway A are restarted. A job in two shards: A's own provider runs one and a provider of B the
#             other. A has both;
#          3. nexus-bench accepts the records that A hands out, and the two shards of job 2 are every second answer of
#             job 1.
# Inputs (environment): GATEWAY_BIN, P2PBENCH_BIN (built programs), NBS_ENGINE (nexus-engine checkout with built
#          target/debug/nexus-bench and nexus-share), NBS_PACK (verified gsm8k pack), NBS_MODEL_FILE (the GGUF), NBS_MODEL
#          (its tag), NBS_ENDPOINT (http://127.0.0.1:port of a server that has this model loaded); optional NBS_LIMIT
#          (questions per job, an even number, default 6).
# Privileges: normal user (p2pbench refuses root, CWE-250). Network: loopback only. CPU only when the model server is.
#          Needs about twice the size of the model file in $TMPDIR while the package is made.
# Security: throw-away keys and tokens from a CSPRNG in an owner-only temporary folder that is removed on exit; they are
#          never printed (CWE-532). TLS with the repository's test certificate for 127.0.0.1, checked by every client
#          (CWE-295). set -euo pipefail.
# Exit codes: 0 pass; anything else: the last line names what failed.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${GATEWAY_BIN:?}" "${P2PBENCH_BIN:?}" "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${NBS_MODEL_FILE:?}" "${NBS_MODEL:?}" "${NBS_ENDPOINT:?}"
[[ "$(id -u)" != 0 ]] || { echo "FAILED: run this as a normal user (p2pbench refuses root)"; exit 1; }
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIMIT="${NBS_LIMIT:-6}"; B="$NBS_ENGINE/target/debug/nexus-bench"; S="$NBS_ENGINE/target/debug/nexus-share"
[[ "$LIMIT" =~ ^[1-9][0-9]{0,2}$ && $((LIMIT % 2)) == 0 ]] || { echo "FAILED: NBS_LIMIT must be an even number"; exit 1; }
FIX="$ROOT/decentralized/gateway-core/tests/fixtures"; CERT="$FIX/tls-test-cert.pem"; TLSKEY="$FIX/tls-test-key.pem"
W="$(mktemp -d)"; declare -A PID=()
cleanup() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 14 "$W"/*.log 2>/dev/null || true; exit 1; }
mkdir "$W/scratch" "$W/packs" "$W/src"
ln -s "$NBS_PACK" "$W/packs/gsm8k"
printf '#!/usr/bin/env bash\nexec "%s" 2>>"%s"\n' "$ROOT/scripts/bench/p2pbench-nexus-runner.sh" "$W/runner.log" >"$W/runner.sh"
RUNNER="$W/runner.sh"; chmod 700 "$RUNNER"
until_ok() { # until_ok SECONDS WHAT COMMAND...: the command every second until it succeeds
  local end=$(($(date +%s) + $1)) what="$2"; shift 2
  until "$@"; do [[ "$(date +%s)" -lt "$end" ]] || fail "$what"; sleep 1; done
}
json() { python3 -I -c "import json,sys;d=json.load(sys.stdin);$1"; } # json CODE: with the JSON text on stdin as d

# --- the package around the model file, and the providers' keys ---
cp -- "$NBS_MODEL_FILE" "$W/src/"
"$S" pack "$W/src" --out "$W/package" --kind model --name fed-check --version 1.0.0 --title "Federation check" \
  --summary "The model file of this check." --licence Apache-2.0 --category models/text --key-dir "$W/lister" \
  --pointer-only --source-url https://example.org/model >"$W/pack.json" & PACKING=$!
cid() { "$S" cid "$1" | python3 -I -c 'import json,sys;t=sys.stdin.read().strip();print(json.loads(t)["cid"] if t.startswith("{") else t.split()[0])'; }
ANY=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku
for d in b1 b2 a1; do "$B" queue draw --result-cid "$ANY" --permille 0 --key-dir "$W/$d" >/dev/null; done
PACK="$(cid "$NBS_PACK/pack.json")"

# --- three gateways: a hub and two members ---
BASE=$((20000 + RANDOM % 20000))
declare -A PORT=([hub]=$BASE [a]=$((BASE + 1)) [b]=$((BASE + 2))) ADMIN=() SIGNING=() ENROLL=()
HUBFED=$((BASE + 3))
for n in hub a b; do
  ADMIN[$n]="$(openssl rand -hex 24)"; SIGNING[$n]="$(openssl rand -hex 24)"; ENROLL[$n]="$(openssl rand -hex 24)"; mkdir "$W/$n-d"
done
gw() { # gw NODE KEY METHOD PATH [JSON]: the answer's text; fails on an HTTP error
  curl -sS --fail-with-body --noproxy '*' --cacert "$CERT" -m 30 -X "$3" -H "Authorization: Bearer $2" \
    -H 'Content-Type: application/json' ${5:+--data-binary "$5"} "https://127.0.0.1:${PORT[$1]}$4"
}
start() { # start NODE PERMILLE: a gateway with its state in $W/NODE-d
  local n="$1" d="$W/$1-d" extra=()
  if [[ "$n" == hub ]]; then
    extra=(GATEWAY_FEDERATION_HUB=on GATEWAY_FEDERATION_HUB_LISTEN="127.0.0.1:$HUBFED" GATEWAY_FEDERATION_HUB_KEY_FILE="$d/hub.key"
      GATEWAY_FEDERATION_HUB_PUBKEY_FILE="$d/hub.pub" GATEWAY_FEDERATION_HUB_MEMBERS_FILE="$d/members.json"
      GATEWAY_BENCH_FEDERATION_HUB=queue)
  else
    extra=(GATEWAY_FEDERATION=on GATEWAY_FEDERATION_URL="https://127.0.0.1:$HUBFED" GATEWAY_FEDERATION_HUB_KEYS="$(cat "$W/hub-d/hub.pub")"
      GATEWAY_FEDERATION_TOKEN_FILE="$d/token" GATEWAY_FEDERATION_KEY_FILE="$d/member.key" GATEWAY_FEDERATION_CA_FILE="$CERT"
      GATEWAY_HUB=on GATEWAY_HUB_DIR="$d/hub" GATEWAY_BENCH=on GATEWAY_BENCH_QUEUE_FILE="$d/queue.jsonl"
      GATEWAY_BENCH_KEY_FILE="$d/queue-key.hex" GATEWAY_BENCH_RESULTS_DIR="$d/results" GATEWAY_BENCH_ADVERTS=required
      GATEWAY_BENCH_VERIFY_PERMILLE="$2" GATEWAY_BENCH_SWARM=both GATEWAY_BENCH_SWARM_URL=federation
      GATEWAY_BENCH_SWARM_POLL_SEC=10 GATEWAY_BENCH_SWARM_JOBS=accept GATEWAY_BENCH_SWARM_OFFER_MIN=1
      GATEWAY_BENCH_SWARM_PACKS="gsm8k=$PACK")
  fi
  env -i PATH="$PATH" HOME="$d" GATEWAY_ID="fed-check-$n" GATEWAY_LISTEN="127.0.0.1:${PORT[$n]}" GATEWAY_ADMIN_KEY="${ADMIN[$n]}" \
    GATEWAY_ENROLL_TOKEN="${ENROLL[$n]}" GATEWAY_SIGNING_KEY="${SIGNING[$n]}" GATEWAY_STATE_FILE="$d/state.json" \
    GATEWAY_ATTACHMENT_DIR="$d/attachments" GATEWAY_WORKSPACE_DIR="$d/workspaces" GATEWAY_TLS_CERT="$CERT" \
    GATEWAY_TLS_KEY="$TLSKEY" "${extra[@]}" "$GATEWAY_BIN" >>"$W/$n.log" 2>&1 & PID[$n]=$!
  until_ok 30 "gateway $n did not start" curl -sf --noproxy '*' --cacert "$CERT" -m 5 -o "$W/health" "https://127.0.0.1:${PORT[$n]}/health"
}
stop() { kill "${PID[$1]}"; wait "${PID[$1]}" 2>/dev/null || true; }
start hub 0
for n in a b; do
  gw hub "${ADMIN[hub]}" POST /v1/admin/federation/tokens "{\"label\":\"$n\"}" | json 'print(d["token"])' >"$W/$n-d/token"
done
start a 1000; start b 0
pending() { gw hub "${ADMIN[hub]}" GET /v1/admin/federation/members | json 'sys.exit(len(d["members"])!=2)'; }
until_ok 40 "the members did not join" pending
for id in $(gw hub "${ADMIN[hub]}" GET /v1/admin/federation/members | json 'print(" ".join(m["member_id"] for m in d["members"]))'); do
  gw hub "${ADMIN[hub]}" POST /v1/admin/federation/members/approve "{\"member_id\":\"$id\",\"trust\":\"trusted\"}" >"$W/out" || fail "approve"
done
echo "a hub and two members over TLS, both trusted"

# --- keys and listings ---
new_key() { gw "$1" "${ADMIN[$1]}" POST /v1/admin/keys '{"name":"'"$2"'"}' | json 'print(d["key"])'; }
wait "$PACKING" || fail "nexus-share pack"
PKG="$(cid "$W/package/manifest.json")"
python3 -I -c 'import json,sys;print(json.dumps({"manifest":open(sys.argv[1]).read()}))' "$W/package/manifest.json" >"$W/listing.json"
rm -rf -- "$W/src" "$W/package/content.car" # only the signed listing is needed from here on
for n in a b; do
  L="$(new_key "$n" lister)"
  gw "$n" "$L" POST /v1/hub/listings "@$W/listing.json" >"$W/out" || fail "listing at $n: $(cat "$W/out")"
  for j in $(gw "$n" "$L" GET /v1/bench/jobs | json 'print(" ".join(x["id"] for x in d["data"]))'); do
    gw "$n" "$L" DELETE "/v1/bench/jobs/$j" >"$W/out" || fail "withdrawing a job"
  done
done
USER="$(new_key a user)"; new_key a own >"$W/a1.key"; new_key b first >"$W/b1.key"; new_key b second >"$W/b2.key"
NEEDS='"needs":{"disk_mb":100,"ram_mb":1000,"modality":"text"}'
submit() { gw a "$USER" POST /v1/bench/jobs '{"model_cid":"'"$PKG"'","suite":"gsm8k","tier":"standard","shards":'"$1"',"request_id":"check-'"$1"'",'"$NEEDS"'}' | json 'print(d["id"])'; }
pass() { # pass NODE NAME: one pass of the provider NAME at gateway NODE
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" NBS_KEY_DIR="$W/$2" \
    NBS_LIMIT="$LIMIT" "$P2PBENCH_BIN" once --gateway "https://127.0.0.1:${PORT[$1]}" --ca-file "$CERT" --key-file "$W/$2.key" \
    --scratch "$W/scratch" --floor-mb 1024 --heartbeat 5s --advert-key "$W/$2/bench-ed25519.pk8" --runner "$RUNNER" \
    --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR \
    --pass-env NBS_LIMIT 2>>"$W/$2.log" || fail "provider $2"
}
view() { gw a "$USER" GET "/v1/bench/jobs/$1"; }
in_state() { view "$1" | json 'sys.exit(d["state"]!="'"$2"'")'; }
offered() { view "$1" | json 'print(d.get("network_job",""))' >"$W/net" && [[ "$(cat "$W/net")" == b* ]]; }
at_b() { # at_b NETWORK_ID: gateway B has queued that job
  gw b "${ADMIN[b]}" GET "/v1/bench/jobs?all=true" | json 'sys.exit(all(x.get("network_job")!="'"$1"'" for x in d["data"]))'
}
done_at_b() {
  gw b "${ADMIN[b]}" GET "/v1/bench/jobs?all=true" |
    json 'sys.exit(all(x.get("network_job")!="'"$1"'" or x["state"]!="done" for x in d["data"]))'
}

# --- 1. a job without a provider at A: run and checked by the providers of B ---
JOB1="$(submit 1)" || fail "the first job"
until_ok 100 "job 1 was not offered" offered "$JOB1"; NET1="$(cat "$W/net")"
until_ok 40 "gateway B did not queue job 1" at_b "$NET1"
echo "job 1: offered after a minute, queued at gateway B"
pass b b1
pass b b2
until_ok 60 "gateway A does not have job 1" in_state "$JOB1" done
json 'assert d["verification"]["verdicts"]=={"verified":1} and d["verification"]["reruns"]==1, d' <<<"$(view "$JOB1")" ||
  fail "verdict of job 1 at A: $(view "$JOB1")"
until_ok 60 "gateway B does not have job 1" done_at_b "$NET1"
echo "job 1: run by one provider of B, checked by another; verified at A and done at B"

# --- 2. hub and gateway A start again; two shards, one at each gateway ---
stop hub; stop a; start hub 0; start a 0
JOB2="$(submit 2)" || fail "the second job"
pass a a1
json 'assert d["shard_states"]=={"queued":1,"submitted":1}, d' <<<"$(view "$JOB2")" || fail "job 2 after A's provider"
until_ok 100 "job 2 was not offered" offered "$JOB2"; NET2="$(cat "$W/net")"
until_ok 60 "gateway B did not queue job 2" at_b "$NET2"
pass b b1
end=$(($(date +%s) + 60)); until in_state "$JOB2" submitted; do [[ "$(date +%s)" -lt "$end" ]] || fail "gateway A does not have both shards. At B: $(gw b "${ADMIN[b]}" GET "/v1/bench/jobs?all=true")"; sleep 1; done
[[ -z "$(ls -A "$W/scratch")" ]] || fail "files were left in the scratch folder"
echo "job 2 (two shards): A's own provider ran one and B's provider the other, after a restart of the hub and of A"

# --- 3. nexus-bench judges what A hands out ---
gw a "$USER" GET "/v1/bench/jobs/$JOB1/shards/0/result" >"$W/r0.json" &&
  gw a "$USER" GET "/v1/bench/jobs/$JOB2/shards/0/result" >"$W/r1.json" &&
  gw a "$USER" GET "/v1/bench/jobs/$JOB2/shards/1/result" >"$W/r2.json" || fail "downloading the results"
"$B" verify "$W"/r[012].json --require-pq >"$W/out" || fail "nexus-bench refuses a result"
python3 -I - "$W" "$LIMIT" "$PKG" <<'PY' || fail "the shards are not the whole run"
import json, sys
w, limit, pkg = sys.argv[1], int(sys.argv[2]), sys.argv[3]
r = [json.load(open(f"{w}/r{i}.json")) for i in range(3)]
assert all(x["model_cid"] == pkg for x in r)
whole, a, b = (x["item_scores_micro"] for x in r)
assert len(whole) == limit and a == whole[0::2] and b == whole[1::2], (whole, a, b)
assert r[1]["sig"]["public_key"] != r[2]["sig"]["public_key"]
print(f"nexus-bench accepts the records; the two shards are the {limit} answers of job 1, by two different providers")
PY
grep -h "bench swarm relay:" "$W"/[ab].log | grep -vE "offered|queued" | sort | uniq -c | head -5 || true
echo "one benchmark queue across a federation: PASS"
