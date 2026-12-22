#!/usr/bin/env bash
# embodied_hands_long_smoke.sh -- real-process check of long remote-hands tasks, long pauses and reconnects (the two
# faults the PC check ENW-PC-5 found, and what was fixed with them; docs/features/embodied-hands.md, "Long tasks and
# long pauses" and "Coming back after a drop"). It builds the Go gateway and p2phands, starts a local gateway with
# GATEWAY_EMBODIED_HANDS=on and runs five cases with the real binaries:
#
#   1. a task of 100 s whose steps are 20 s apart, with a 10 s lease: longer than the gateway's 90 s idle limit and
#      every gap twice the lease. Expect done with 5 steps (before: provider_gone, or lease_lapsed at step 2).
#   2. a pause of 25 s for the person (presence file), 2.5 times the lease, then resume. Expect done with 3 steps.
#   3. the requester stops its heartbeats while the task is paused. Expect stopped / lease_lapsed long before the
#      120 s pause budget is used up, although the person is still there.
#   4. the gateway is restarted, so it has forgotten the provider. Expect "registered again as hp_..." and a new task
#      for the new id ending done.
#   5. a provider started with --offer-s 60 ends by itself with "the offer has ended" (runs beside cases 1 to 3).
#
# Between the cases each provider is stopped with the default signal of kill (SIGTERM) and must leave the body
# directory at once: a key may have two providers only, so a registration left behind would block the later cases.
#
# Usage: bash scripts/embodied_hands_long_smoke.sh      (about 4 minutes; Linux/macOS, developer machines and CI)
# Environment: EMBODIED_SMOKE_PORT  local port of the test gateway (default 18932)
# Exit codes: 0 every case behaved as expected; 1 a case did not; other values come from a failed build or tool.
# Needs: go, curl, python3 (only to print random hex and read one JSON field). No privileges; do not run as root.
#
# Security: plain HTTP on 127.0.0.1 only (GATEWAY_ALLOW_INSECURE_HTTP and --allow-http: INSECURE, DEV ONLY, a
# loopback test); all secrets are random per run, kept in a mktemp folder with umask 077 and never printed; curl
# reads its Authorization header from a file, so no key appears in a process list (CWE-214); the folder and every
# process the script started are removed on exit (trap). Nothing is done on the machine: the dry executor only asks
# the gate and waits. Variables are quoted and no input is evaluated (CWE-78).
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
cleanup() {
  # Stop only what this script started and what is still running (its own background jobs, so a process id that
  # was given to another program in the meantime is never touched), then remove the work folder with its keys.
  local p
  for p in $(jobs -pr); do kill "$p" 2>/dev/null || true; done
  rm -rf "$W"
}
trap cleanup EXIT
PORT="${EMBODIED_SMOKE_PORT:-18932}"
# SECURITY: the port is the only value taken from outside; digits only (CWE-20).
case "$PORT" in '' | *[!0-9]*) echo "EMBODIED_SMOKE_PORT must be a port number" >&2; exit 2 ;; esac
URL="http://127.0.0.1:${PORT}"
rnd() { python3 -I -c "import secrets,sys;print(secrets.token_hex(int(sys.argv[1])))" "$1"; }
fail() { echo "FAIL: $1"; exit 1; }

(cd "$ROOT/P2P-AI-Gateways/Go" && go build -o "$W/gateway" ./cmd/gateway)
(cd "$ROOT/P2P-AI-Nodes/Go" && go build -o "$W/p2phands" ./cmd/p2phands)
ADMIN="$(rnd 24)"
SIGNING="$(rnd 32)"
ENROLL="$(rnd 24)"
GW_PID=""
start_gateway() {
  # SECURITY-WARNING: plain HTTP, loopback only (INSECURE - DEV ONLY). The keys live in the state file, so a
  # restarted gateway still knows them; the hands book is memory only and is empty after a restart.
  GATEWAY_LISTEN="127.0.0.1:${PORT}" GATEWAY_ALLOW_INSECURE_HTTP=true GATEWAY_ADMIN_KEY="$ADMIN" \
    GATEWAY_SIGNING_KEY="$SIGNING" GATEWAY_ENROLL_TOKEN="$ENROLL" GATEWAY_EMBODIED_HANDS=on \
    GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/att" GATEWAY_WORKSPACE_DIR="$W/ws" \
    "$W/gateway" >>"$W/gw.log" 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 50); do curl -fsS "$URL/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
  fail "the gateway did not start"
}
start_gateway

# SECURITY: the bearer keys go to curl in header files (-H @file), never on a command line (CWE-214).
printf 'Authorization: Bearer %s\n' "$ADMIN" >"$W/admin.hdr"
mkkey() {
  curl -fsS -H @"$W/admin.hdr" -H 'Content-Type: application/json' --data "{\"name\":\"$1\"}" \
    "$URL/v1/admin/keys" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['key'])"
}
mkkey prov >"$W/prov.key"
mkkey prov2 >"$W/prov2.key"
mkkey req >"$W/req.key"
printf 'Authorization: Bearer %s\n' "$(cat "$W/req.key")" >"$W/req.hdr"
# listed ID succeeds while the body directory lists that provider id.
listed() {
  local out
  out="$(curl -fsS -H @"$W/req.hdr" "$URL/v1/embodied/bodies")"
  case "$out" in *"$1"*) return 0 ;; esac
  return 1
}
"$W/p2phands" keygen --out "$W/node.seed" >"$W/node.pub"
"$W/p2phands" keygen --out "$W/node2.seed" >/dev/null
"$W/p2phands" keygen --out "$W/req.seed" >/dev/null
NODE="$(cat "$W/node.pub")"
step='{"intent":"click","app":"notepad","reversibility":"undoable"}'
printf '[%s,%s,%s,%s,%s]' "$step" "$step" "$step" "$step" "$step" >"$W/steps5.json"
printf '[%s,%s,%s]' "$step" "$step" "$step" >"$W/steps3.json"
export P2P_HANDS_GATEWAY="$URL"

# serve LOG ARGS... starts a provider in the background and waits for its first line ("provider hp_... node ...").
SERVE_PID=""
SERVE_LOG=""
serve() {
  local log="$1"
  SERVE_LOG="$log"
  shift
  P2P_HANDS_KEY_FILE="$W/prov.key" "$W/p2phands" serve --allow-http --node-key "$W/node.seed" --apps notepad \
    --sandboxes vm --os linux --executor dry "$@" >"$log" 2>&1 &
  SERVE_PID=$!
  for _ in $(seq 1 50); do grep -q '^provider hp_' "$log" && return 0; sleep 0.2; done
  fail "the provider did not register ($log)"
}
# provider_id LOG prints the newest provider id a serve log names (the first line, or a "registered again" line).
provider_id() { grep -o 'hp_[0-9a-f]\{16\}' "$1" | tail -1; }
# request LOG ARGS... runs one task to its end; the status lines go to LOG. Returns p2phands' exit code.
request() {
  local log="$1" hp="$2"
  shift 2
  P2P_HANDS_KEY_FILE="$W/req.key" timeout 300 "$W/p2phands" request --allow-http --requester-key "$W/req.seed" \
    --provider "$hp" --node "$NODE" --apps notepad --intents navigate,click "$@" >"$log" 2>&1
}
# stop_serve stops the provider as a service manager would (SIGTERM) and checks that it took its registration with
# it: the body must be gone from the directory at once, not after the gateway's 90 s idle limit.
stop_serve() {
  local hp
  hp="$(provider_id "$SERVE_LOG")"
  listed "$hp" || fail "the provider $hp was not in the directory before the stop"
  kill "$SERVE_PID" 2>/dev/null || true
  wait "$SERVE_PID" 2>/dev/null || true
  if listed "$hp"; then fail "the stopped provider $hp is still in the directory"; fi
}
# await_step LOG waits until the provider has taken the first step of a task, so the person "arrives" in the
# middle of a running task and not before it was admitted (a task is never started while the person is there).
await_step() {
  for _ in $(seq 1 100); do grep -q 'step 1 .* allowed' "$1" && return 0; sleep 0.2; done
  fail "the task did not start ($1)"
}

echo "== 5. (in the background) a provider offered for 60 s ends by itself"
P2P_HANDS_KEY_FILE="$W/prov2.key" "$W/p2phands" serve --allow-http --node-key "$W/node2.seed" --apps notepad \
  --sandboxes vm --os linux --executor dry --offer-s 60 >"$W/offer.log" 2>&1 &
OFFER_PID=$!

echo "== 1. a 100 s task, steps 20 s apart, lease 10 s: expect done with 5 steps"
serve "$W/prov1.log" --steps "$W/steps5.json" --dry-step-s 20
START=$SECONDS
request "$W/req1.log" "$(provider_id "$W/prov1.log")" --lease 10 --beat 2 || { cat "$W/req1.log" "$W/prov1.log"; fail "case 1: the long task did not end done"; }
TOOK=$((SECONDS - START))
tail -2 "$W/req1.log"
grep -q 'status=done steps=5' "$W/req1.log" || fail "case 1: want status=done steps=5"
[ "$TOOK" -ge 91 ] || fail "case 1: the task took only ${TOOK} s, it must outlast the gateway's 90 s"
grep -q 'registered again' "$W/prov1.log" && fail "case 1: the working provider must not have been dropped"
echo "   done after ${TOOK} s, the provider kept its registration"
stop_serve

echo "== 2. a 25 s pause for the person with a 10 s lease, then resume: expect done with 3 steps"
FLAG="$W/here.flag"
serve "$W/prov2.log" --steps "$W/steps3.json" --dry-step-s 2 --presence-file "$FLAG" --yield-wait-s 120
request "$W/req2.log" "$(provider_id "$W/prov2.log")" --lease 10 --beat 2 &
REQ_PID=$!
await_step "$W/prov2.log"
: >"$FLAG" # the person arrives
sleep 25
rm -f "$FLAG" # and leaves again
wait "$REQ_PID" || { cat "$W/req2.log" "$W/prov2.log"; fail "case 2: the paused task did not end done"; }
tail -1 "$W/req2.log"
grep -q 'status=done steps=3' "$W/req2.log" || fail "case 2: want status=done steps=3"
grep -q 'paused for the person, resuming' "$W/prov2.log" || fail "case 2: the task was not paused and resumed"
grep 'paused for the person' "$W/prov2.log" | head -1
stop_serve

echo "== 3. the requester goes silent during a pause: expect stopped lease_lapsed long before the 120 s budget"
serve "$W/prov3.log" --steps "$W/steps3.json" --dry-step-s 2 --presence-file "$FLAG" --yield-wait-s 120
START=$SECONDS
request "$W/req3.log" "$(provider_id "$W/prov3.log")" --lease 10 --beat 2 --stop-beats-after 6 &
REQ_PID=$!
await_step "$W/prov3.log"
: >"$FLAG" # the person arrives and stays
set +e
wait "$REQ_PID"
RC=$?
set -e
TOOK=$((SECONDS - START))
rm -f "$FLAG"
tail -1 "$W/req3.log"
[ "$RC" -eq 1 ] || fail "case 3: the request must end with exit code 1, got $RC"
grep -q 'status=stopped .*error=lease_lapsed' "$W/req3.log" || fail "case 3: want stopped with lease_lapsed"
[ "$TOOK" -le 60 ] || fail "case 3: the pause ended only after ${TOOK} s"
echo "   stopped after ${TOOK} s while the person was still there"
stop_serve

echo "== 4. the gateway restarts: expect the provider to register again and to run a task under its new id"
serve "$W/prov4.log" --steps "$W/steps3.json" --dry-step-s 1
FIRST="$(provider_id "$W/prov4.log")"
kill "$GW_PID" 2>/dev/null || true
wait "$GW_PID" 2>/dev/null || true
start_gateway
for _ in $(seq 1 150); do grep -q 'registered again as hp_' "$W/prov4.log" && break; sleep 0.2; done
grep 'registered again as hp_' "$W/prov4.log" | sed 's/^[^ ]* /   /' || fail "case 4: the provider did not register again"
SECOND="$(provider_id "$W/prov4.log")"
[ "$SECOND" != "$FIRST" ] || fail "case 4: the provider must have a new id"
request "$W/req4.log" "$SECOND" --lease 10 --beat 2 || { cat "$W/req4.log" "$W/prov4.log"; fail "case 4: the task for the new id did not end done"; }
tail -1 "$W/req4.log"
grep -q 'status=done steps=3' "$W/req4.log" || fail "case 4: want status=done steps=3"
stop_serve

echo "== 5. the 60 s offer: expect the provider to have ended by itself with exit code 0"
# It was started before case 1, so its 60 s are long over: it must have ended by itself, without any help.
for _ in $(seq 1 150); do kill -0 "$OFFER_PID" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$OFFER_PID" 2>/dev/null; then cat "$W/offer.log"; fail "case 5: the provider is still running after its offer"; fi
set +e
wait "$OFFER_PID"
RC=$?
set -e
grep 'the offer has ended' "$W/offer.log" || fail "case 5: no 'the offer has ended' line"
[ "$RC" -eq 0 ] || fail "case 5: want exit code 0, got $RC"
echo "== long smoke passed"
