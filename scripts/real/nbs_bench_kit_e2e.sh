#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_bench_kit_e2e.sh
# Purpose: real check of the desktop app's benchmark provider (NBS-40, NBS-42; docs/features/benchmark-desktop-kit.md)
#          without a window: the kit is built from real programs, the app's own code (core/src/bench_kit.rs, through
#          core/examples/bench_provider.rs) makes a key on this computer's TLS gateway, checks the kit and starts it, and
#          a real Hugging Face model is scored. Then the provider is stopped in the middle of a job, and once more the
#          "app" is killed: both times every program must end, the model must be gone and the gateway must hand the job to
#          somebody else again. Last, one changed byte in the kit must keep the provider from starting.
# Inputs (environment): NBS_ENGINE = nexus-engine checkout with release builds of nexus-runtime and nexus-bench; NBS_PACK =
#          a verified gsm8k pack folder (its first 8 questions become the kit's pack); GATEWAY_BIN = a built gateway.
#          Optional: NBS_HF_REPO and NBS_HF_FILE (one .gguf file of that repo). Only as root: NBS_PROVIDER_USER = an
#          unprivileged user for the app and the provider. HTTPS_PROXY and SSL_CERT_FILE are used when they are set.
# Privileges: normal user (p2pbench refuses root). Network: huggingface.co and its CDN only, no token.
# Security: the gateway listens on 127.0.0.1 with a throw-away CA; throw-away keys from a CSPRNG; everything is in an
#          owner-only temporary folder that is removed on exit; no secret and no proxy address is printed (CWE-532); CPU
#          only; only programs that this script started are stopped.
# Exit codes: 0 pass; anything else: the last line names what failed.
# Dependencies: bash, curl, python3 (3.11+), openssl, go and cargo (build p2pbench and the helper); about 1 GB of disk.
# =============================================================================
set -euo pipefail
: "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${GATEWAY_BIN:?}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
umask 077
W="$(mktemp -d)"; S="$W/setup"; GW_PID=""; APP_PID=""
cleanup() {
  exec 9>&- || true # the app sees the end of its input and stops the provider
  [[ -n "$APP_PID" ]] && wait "$APP_PID" 2>/dev/null || true
  [[ -n "$GW_PID" ]] && kill "$GW_PID" 2>/dev/null || true
  rm -rf -- "$W"
}
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 25 "$W/app.log" 2>/dev/null || true; tail -n 5 "$W/gateway.log" 2>/dev/null || true; exit 1; }

# The kit, with a pack of 8 questions so that a run is short.
mkdir -p "$W/small" "$W/packs" "$S/secrets" "$S/tls/ca"
head -n 8 "$NBS_PACK/items.jsonl" >"$W/small/items.jsonl"
python3 -I - "$NBS_PACK/pack.json" "$W/small/spec.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
json.dump({k: p[k] for k in ("benchmark", "benchmark_version", "title", "dataset", "harness", "scorer")}, open(sys.argv[2], "w"))
PY
"$NBS_ENGINE/target/release/nexus-bench" pack build "$W/small/spec.json" --items "$W/small/items.jsonl" \
  --out-dir "$W/packs/gsm8k" --key-dir "$W/packkey" --pq >/dev/null
python3 -I "$REPO/scripts/bench_kit.py" build --engine "$NBS_ENGINE" --packs "$W/packs" --out "$S/bench-kit" --prebuilt | tail -n 1
cargo build --quiet --locked --release --manifest-path "$REPO/P2P-AI-Desktop/core/Cargo.toml" --example bench_provider
cp "$REPO/P2P-AI-Desktop/core/target/release/examples/bench_provider" "$W/app"

# This computer's gateway, as Set up leaves it: TLS with an own CA, the admin key in secrets/.
PORT=$((20000 + RANDOM % 20000)); GW="https://127.0.0.1:$PORT"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=check CA" \
  -keyout "$W/ca.key" -out "$S/tls/ca/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=gateway" -keyout "$W/gw.key" -out "$W/gw.csr" 2>/dev/null
openssl x509 -req -in "$W/gw.csr" -CA "$S/tls/ca/ca.pem" -CAkey "$W/ca.key" -days 2 -out "$W/gw.pem" \
  -extfile <(echo "subjectAltName=IP:127.0.0.1") 2>/dev/null
echo "GATEWAY_API_PORT=$PORT" >"$S/.env"
openssl rand -hex 24 >"$S/secrets/admin_key"; ADMIN="$(cat "$S/secrets/admin_key")"
env -i PATH="$PATH" HOME="$W" ${HTTPS_PROXY:+HTTPS_PROXY="$HTTPS_PROXY"} ${SSL_CERT_FILE:+SSL_CERT_FILE="$SSL_CERT_FILE"} \
  GATEWAY_LISTEN="127.0.0.1:$PORT" GATEWAY_TLS_CERT="$W/gw.pem" GATEWAY_TLS_KEY="$W/gw.key" GATEWAY_ADMIN_KEY="$ADMIN" \
  GATEWAY_ENROLL_TOKEN="$(openssl rand -hex 24)" GATEWAY_SIGNING_KEY="$(openssl rand -hex 24)" \
  GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/attachments" GATEWAY_WORKSPACE_DIR="$W/workspaces" \
  GATEWAY_BENCH=on GATEWAY_BENCH_HF=on GATEWAY_BENCH_ADVERTS=required GATEWAY_BENCH_QUEUE_FILE="$W/queue.jsonl" \
  GATEWAY_BENCH_KEY_FILE="$W/queue-key.hex" GATEWAY_BENCH_RESULTS_DIR="$W/results" \
  "$GATEWAY_BIN" >"$W/gateway.log" 2>&1 & GW_PID=$!
call() { curl -fsS --noproxy '*' --cacert "$S/tls/ca/ca.pem" -m 60 "$@"; }
for _ in $(seq 50); do call "$GW/health" >/dev/null 2>&1 && break; sleep 0.2; done
DEV="$(call -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"name":"developer"}' "$GW/v1/admin/keys" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["key"])')" || fail "the gateway did not start"

AS=()
if [[ "$(id -u)" == 0 ]]; then
  # SECURITY: p2pbench refuses root (CWE-250), so the app and what it starts belong to an unprivileged user.
  AS=(runuser -u "${NBS_PROVIDER_USER:?as root, set NBS_PROVIDER_USER to an unprivileged user}" --)
  chown -R "$NBS_PROVIDER_USER" "$S"; chmod 711 "$W"; chmod 755 "$W/app"
fi
# ask TIER: a developer asks for the model's score. Prints the job's id.
ask() {
  call -H "Authorization: Bearer $DEV" "$GW/v1/bench/hf" \
    -d '{"repo":"'"${NBS_HF_REPO:-HuggingFaceTB/SmolLM2-135M-Instruct}"'","suite":"gsm8k","tier":"'"$1"'"'"${NBS_HF_FILE:+,\"file\":\"$NBS_HF_FILE\"}"'}' |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["job"])'
}
# start: the app with a pipe as its input. Closing descriptor 9 is what Stop and the app's end do.
start() {
  rm -f "$W/in"; mkfifo "$W/in"; : >"$W/app.log"
  ${AS[@]+"${AS[@]}"} "$W/app" "$S" 5 <"$W/in" >>"$W/app.log" 2>&1 & APP_PID=$!
  exec 9>"$W/in"
}
# until TEXT SECONDS: waits for a line of the app's log.
until_log() {
  for _ in $(seq $(($2 * 5))); do grep -q -- "$1" "$W/app.log" && return 0; kill -0 "$APP_PID" 2>/dev/null || break; sleep 0.2; done
  fail "the provider did not say \"$1\""
}
# serving: waits until the job's own model server runs, the most that a stop has to end.
serving() {
  until_log "running job $1" 60
  for _ in $(seq 300); do pgrep -f "^$S/bench-kit/bin/nexus-runtime serve" >/dev/null && return 0; sleep 0.2; done
  fail "the model server did not start"
}
# ended SECONDS: nothing of the provider may run any more, and no model may be left.
ended() {
  for _ in $(seq $(($1 * 5))); do pgrep -f "$S/bench" >/dev/null || break; sleep 0.2; done
  ! pgrep -fa "$S/bench" || fail "a program was left running"
  [[ -z "$(ls -A "$S/bench/work")" ]] || fail "the provider kept files"
}

JOB="$(ask quick)"
start
until_log "submitted" 600
grep "^app:\|bench:" "$W/app.log" | cut -c1-160
call -H "Authorization: Bearer $DEV" "$GW/v1/bench/jobs/$JOB/shards/0/result" >"$W/result.json"
"$NBS_ENGINE/target/release/nexus-bench" verify "$W/result.json" --require-pq >/dev/null || fail "the record is not valid"
python3 -I - "$W" <<'PY'
import json, sys
r, log = json.load(open(f"{sys.argv[1]}/result.json")), open(f"{sys.argv[1]}/app.log").read()
assert f"signed with {r['sig']['public_key']}" in log, "signed with another key than the app shows"
assert len(r["item_scores_micro"]) == 8 and r["hardware"] == "cpu-provider", r["hardware"]
print("scored:", r["model_name"], "value", r["value_micro"], "on", len(r["item_scores_micro"]), "questions")
PY
until_log "no work for this computer" 60
[[ -z "$(ls -A "$S/bench/work")" ]] || fail "the provider kept the model"

JOB="$(ask standard)"
serving "$JOB"
exec 9>&-
wait "$APP_PID" || fail "the app ended with an error"; APP_PID=""
grep "^app: the provider stopped" "$W/app.log"
ended 0
echo "stopped in the middle of a job: no program and no file is left"

start
serving "$JOB"
pkill -KILL -f "^$W/app $S" || fail "the app was not running"
wait "$APP_PID" 2>/dev/null || true; APP_PID=""; exec 9>&-
BEGIN=$SECONDS
ended 30
echo "app killed in the middle of a job: everything had ended after $((SECONDS - BEGIN)) s, no file is left"
start
until_log "running job $JOB" 60
echo "the gateway hands the same job out again"
exec 9>&-; wait "$APP_PID" || true; APP_PID=""
ended 0

printf ' ' >>"$S/bench-kit/packs/gsm8k/items.jsonl"
start
wait "$APP_PID" && fail "a changed kit was started" || true; APP_PID=""
grep "is not the file that belongs" "$W/app.log" || fail "the changed file was not named"
echo "PASS"
