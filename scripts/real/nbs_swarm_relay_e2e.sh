#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_swarm_relay_e2e.sh
# Purpose: real check of NBS-35 (docs/features/benchmark-swarm-relay.md): the gateway's relay code against a REAL
#          nexus-runtime with `share_bench` on. The runtime first gets one signed benchmark record (hybrid
#          signature), then `p2pbench swarm-publish` hands it one more. Then one relay round runs: the gateway's own record must arrive in the runtime byte for
#          byte, and the runtime's record must arrive in the gateway, verified, with origin "swarm".
# Inputs (environment): NEXUS_RUNTIME_BIN = a built nexus-runtime of nexus-engine (with NBS-34). Optional:
#          NEXUS_BENCH_BIN = a built nexus-bench, to check the job side too. Only when run as
#          root: NBS_PROVIDER_USER = an unprivileged user for the p2pbench step.
# Privileges: normal user. Network: loopback only (no STUN or rendezvous server is set, LAN listening off).
# Security: throw-away random token in an owner-only temporary folder that is removed on exit; the token is never
#          printed (CWE-532); own HOME and settings file, so real swarm settings are untouched; set -euo pipefail.
# Exit codes: 0 pass; anything else: the last line names what failed.
# Dependencies: bash, curl, python3, openssl, go (builds p2pbench into the temporary folder).
# =============================================================================
set -euo pipefail
: "${NEXUS_RUNTIME_BIN:?set NEXUS_RUNTIME_BIN to a built nexus-runtime}"
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W="$(mktemp -d)"; PID=""
cleanup() { [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 15 "$W/rt.log" 2>/dev/null || true; exit 1; }
mkdir "$W/home" "$W/state" "$W/models"
RT="$NEXUS_RUNTIME_BIN"
# SECURITY: the runtime gets its own HOME and settings file.
run_rt() { HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" "$@"; }
run_rt "$RT" swarm enable --accept >/dev/null
run_rt "$RT" swarm set share_community on >/dev/null
run_rt "$RT" swarm set share_bench on >/dev/null
python3 -I - "$W/state/swarm.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []; s["lan_listen"] = False
json.dump(s, open(sys.argv[1], "w"))
PY
PORT=$((20000 + RANDOM % 20000)); URL="http://127.0.0.1:$PORT"
openssl rand -hex 24 >"$W/token"
# Started directly, not through run_rt: a function sent to the background runs in a subshell, $! would be that
# subshell, and the runtime itself would outlive this script (cleanup killed only the subshell).
# SECURITY: no server with sharing switched on is left listening after the check (CWE-404).
HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" NEXUS_MANAGEMENT_TOKEN="$(cat "$W/token")" \
  "$RT" serve --models-dir "$W/models" --port "$PORT" >"$W/rt.log" 2>&1 & PID=$!
auth() { curl -sS --noproxy '*' -m 20 -H "Authorization: Bearer $(cat "$W/token")" "$@"; }
for _ in $(seq 100); do curl -sf --noproxy '*' -m 5 "$URL/health" >/dev/null 2>&1 && break; sleep 0.3; done
for _ in $(seq 60); do auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"running":true' && break; sleep 0.5; done
auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"running":true' || fail "the runtime does not share benchmark records"
REC="$ROOT/P2P-AI-Nodes/Go/sharepkg/testdata/bench-result-hybrid.json"
R="$(auth -w '\n%{http_code}' --data-binary "@$REC" "$URL/v1/nexus/swarm/bench/records")"
[[ "$R" == *'"new":true'*200 ]] || fail "the runtime refused the hybrid record: ${R:0:200}"
echo "the real runtime shares benchmark records and holds one hybrid-signed record"
# The provider client publishes a result record of its own (Ed25519) through the same runtime.
(cd "$ROOT/P2P-AI-Nodes/Go" && go build -o "$W/p2pbench" ./cmd/p2pbench)
mkdir "$W/records"; cp "$ROOT/P2P-AI-Nodes/Go/sharepkg/testdata/bench-result-ed25519.json" "$W/records/"
echo '{"format":"not a record"}' >"$W/records/other.json"
PROV=()
if [[ "$(id -u)" == 0 ]]; then
  # p2pbench refuses to run as root (CWE-250): run that one step as the unprivileged user named in NBS_PROVIDER_USER,
  # with its own copies of the binary, the token and the records.
  : "${NBS_PROVIDER_USER:?as root, set NBS_PROVIDER_USER to an unprivileged user for the p2pbench step}"
  chmod 711 "$W"; mkdir "$W/prov"; cp "$W/p2pbench" "$W/token" "$W/prov/"; cp -r "$W/records" "$W/prov/records"
  chown -R "$NBS_PROVIDER_USER" "$W/prov"; chmod 700 "$W/prov"
  PROV=(runuser -u "$NBS_PROVIDER_USER" --); P="$W/prov"
else
  P="$W"
fi
OUT="$("${PROV[@]}" "$P/p2pbench" swarm-publish --runtime "$URL" --token-file "$P/token" "$P/records")"
[[ "$OUT" == '{"sent":1,"skipped":1}' ]] || fail "p2pbench swarm-publish: $OUT"
auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"records":2' || fail "the runtime does not hold the provider's record"
echo "p2pbench swarm-publish: the provider's verified record is in the runtime, other JSON was skipped"
cd "$ROOT/P2P-AI-Gateways/Go"
NBS_SWARM_RUNTIME_URL="$URL" NBS_SWARM_TOKEN_FILE="$W/token" NBS_SWARM_IMPORT_RECORD="$REC" \
  go test ./internal/gateway/ -run 'TestBenchSwarmRealRuntime$' -count=1 -v 2>&1 | tee "$W/go.log" | grep -E '^(---|\s+bench_swarm|ok|FAIL)' || true
grep -q -- '--- PASS: TestBenchSwarmRealRuntime' "$W/go.log" || fail "the relay round against the real runtime"
auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"records":2' || fail "the runtime does not hold two records"
echo "one relay round: the gateway's record is in the runtime, the runtime's record is in the gateway (origin swarm)"

# Job side: a job signed by the real nexus-bench, witnessed and queued by the gateway code; then the Rust tools
# check the witness the gateway signed and place the job in the queue at the gateway's time.
if [[ -n "${NEXUS_BENCH_BIN:-}" ]]; then
  B="$NEXUS_BENCH_BIN"; CID=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku; mkdir "$W/q"
  printf '{"format":"nexus-bench-job-v1","model_cid":"%s","pack_cid":"%s","benchmark":"gsm8k","tier":"quick","shards":1,"needs":{"disk_mb":2000,"ram_mb":4000,"vram_mb":0,"modality":"text"},"verify_permille":200,"posted_at":"%s"}' \
    "$CID" "$CID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$W/job.json"
  JOB="$("$B" queue sign-job "$W/job.json" --key-dir "$W/keys" --out "$W/q/job.json" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["cid"])')"
  R="$(auth -w '\n%{http_code}' --data-binary "@$W/q/job.json" "$URL/v1/nexus/swarm/bench/records")"
  [[ "$R" == *'"new":true'*200 ]] || fail "the runtime refused the job: ${R:0:200}"
  NBS_SWARM_RUNTIME_URL="$URL" NBS_SWARM_TOKEN_FILE="$W/token" NBS_SWARM_JOB="$W/q/job.json" \
    go test ./internal/gateway/ -run 'TestBenchSwarmRealWitness$' -count=1 -v 2>&1 | tee "$W/go2.log" | grep -E '^(---|\s+bench_swarm|ok|FAIL)' || true
  grep -q -- '--- PASS: TestBenchSwarmRealWitness' "$W/go2.log" || fail "the job round against the real runtime"
  WCID="$(auth "$URL/v1/nexus/swarm/bench/records?kind=witness" | python3 -I -c 'import json,sys;r=json.load(sys.stdin)["records"];assert len(r)==1,r;print(r[0]["cid"])')"
  auth -o "$W/q/witness.json" "$URL/v1/nexus/swarm/bench/record?cid=$WCID"
  "$B" queue verify "$W/q/witness.json" >/dev/null || fail "nexus-bench refuses the witness the gateway signed"
  python3 -I - "$B" "$W/q" "$JOB" <<'PY' || fail "nexus-bench does not place the job by the gateway's witness"
import json, subprocess, sys, time
o = json.loads(subprocess.check_output([sys.argv[1], "queue", "order", sys.argv[2], "--witnesses", "1"]))
q = o["queue"]
assert len(q) == 1 and q[0]["job"] == sys.argv[3] and abs(q[0]["order_at"] - time.time()) < 300, o
PY
  echo "jobs: the gateway witnessed and queued a job signed by nexus-bench; nexus-bench accepts the gateway's witness and orders the job by it"
else
  echo "jobs: skipped (set NEXUS_BENCH_BIN to a built nexus-bench to check the job side)"
fi
echo "benchmark swarm relay against the real runtime: PASS"
