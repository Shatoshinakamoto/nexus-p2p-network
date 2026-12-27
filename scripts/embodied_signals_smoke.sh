#!/usr/bin/env bash
# embodied_signals_smoke.sh -- real-process smoke test of signals between the machines on one device list (ENW-26,
# docs/features/embodied-body.md): builds the Go gateway, p2pnode and p2phands, starts a local gateway with remote hands
# and the fleet log on, and lets three "machines" (three folders with a key, a config and a list file each) do what a
# person does: start a fleet, add two machines, sync the list, signal, listen, remove a machine. Checks what each one
# hears and prints it, and whose tasks remote hands take. About 20 seconds after the builds. Linux/macOS, developer machines and CI only.
#
# Environment: EMBODIED_SIGNALS_PORT (default 18933), the loopback port of the gateway.
# Exit codes: 0 every check held; 1 one did not (the line that says FAIL).
#
# Security: plain HTTP on 127.0.0.1 only (GATEWAY_ALLOW_INSECURE_HTTP and --allow-http, INSECURE, DEV ONLY: loopback test).
# All secrets are random per run, kept in a mktemp folder with umask 077 and never printed; the folder and the programs
# this script started are removed on exit (trap).
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
PIDS=()
cleanup() {
  # Only the programs this script started.
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$W"
}
trap cleanup EXIT
PORT="${EMBODIED_SIGNALS_PORT:-18933}"
URL="http://127.0.0.1:${PORT}"
rnd() { python3 -I -c "import secrets,sys;print(secrets.token_hex(int(sys.argv[1])))" "$1"; }
fail() { echo "FAIL: $1"; exit 1; }

(cd "$ROOT/P2P-AI-Gateways/Go" && go build -o "$W/gateway" ./cmd/gateway) &
B1=$!
(cd "$ROOT/P2P-AI-Nodes/Go" && go build -o "$W/" ./cmd/p2pnode ./cmd/p2phands) &
B2=$!
wait "$B1"
wait "$B2"
ADMIN="$(rnd 24)"
GATEWAY_LISTEN="127.0.0.1:${PORT}" GATEWAY_ALLOW_INSECURE_HTTP=true GATEWAY_ADMIN_KEY="$ADMIN" \
  GATEWAY_SIGNING_KEY="$(rnd 32)" GATEWAY_ENROLL_TOKEN="$(rnd 24)" GATEWAY_EMBODIED_HANDS=on GATEWAY_FLEET_LOG=on \
  GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/att" GATEWAY_WORKSPACE_DIR="$W/ws" \
  "$W/gateway" >"$W/gw.log" 2>&1 &
PIDS+=("$!")
for _ in $(seq 1 50); do curl -fsS "$URL/health" >/dev/null 2>&1 && break; sleep 0.2; done

mkkey() {
  curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' --data "{\"name\":\"$1\"}" \
    "$URL/v1/admin/keys" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['key'])"
}
mkkey mine >"$W/api-key" # the person's own key: the gateway carries one device list per key
mkkey stranger >"$W/api-key-stranger"
export P2P_HANDS_GATEWAY="$URL"

declare -A PUB
for m in pc laptop phone stranger; do
  mkdir "$W/$m"
  # The identity key of a node and the seed file of p2phands are the same format: one key per machine is enough.
  PUB[$m]="$("$W/p2phands" keygen --out "$W/$m/identity.key")"
  # Only the gateway's address and the key file matter to --fleet-op; the other two fields must be there.
  printf '{"node_name":"%s","gateway_url":"%s","gateway_id":"smoke","gateway_public_key_hex":"%s","identity_key_file":"identity.key"}' \
    "$m" "$URL" "$(rnd 32)" >"$W/$m/node.json"
done
# node MACHINE API-KEY-FILE ARGS: one p2pnode --fleet-op call of that machine against the gateway.
node() {
  local m="$1" k="$2"
  shift 2
  "$W/p2pnode" --config "$W/$m/node.json" --fleet-log "$W/$m/fleet.json" --fleet-api-key-file "$W/$k" "$@" 2>>"$W/$m/fleet.err"
}
json() { python3 -I -c "import sys,json;print(json.load(sys.stdin)$1)"; }
# hands MACHINE API-KEY-FILE signal|listen ARGS
hands() {
  local m="$1" k="$2" c="$3"
  shift 3
  P2P_HANDS_KEY_FILE="$W/$k" "$W/p2phands" "$c" --allow-http --node-key "$W/$m/identity.key" --fleet-log "$W/$m/fleet.json" "$@"
}
events() { python3 -I -c "import sys,json;print(' '.join(json.loads(l)['event']+'/'+json.loads(l).get('label','') for l in sys.stdin))"; }
# expect TEXT GOT WANT
expect() { if [ "$2" = "$3" ]; then echo "ok: $1: '$2'"; else fail "$1: got '$2', want '$3'"; fi; }

echo "== 1. one device list for three machines, made with p2pnode"
ID="$(node pc api-key --fleet-op genesis --fleet-label home --fleet-yes | json "['fleet_id']")"
node pc api-key --fleet-op add --fleet-device "${PUB[laptop]}" --fleet-label work --fleet-id "$ID" --fleet-yes >/dev/null
node pc api-key --fleet-op add --fleet-device "${PUB[phone]}" --fleet-label mobile --fleet-id "$ID" --fleet-yes >/dev/null
for m in laptop phone; do
  expect "$m synced" "$(node "$m" api-key --fleet-op sync --fleet-id "$ID" | json "['members']")" 3
done

echo "== 2. the phone listens, the laptop looks once, the PC signals"
# Not through hands(): a function in the background is a shell around the program, and Ctrl-C has to reach the program.
P2P_HANDS_KEY_FILE="$W/api-key" "$W/p2phands" listen --allow-http --node-key "$W/phone/identity.key" \
  --fleet-log "$W/phone/fleet.json" --fleet-id "$ID" --every 5 >"$W/phone.out" 2>"$W/phone.err" &
PHONE=$!
PIDS+=("$PHONE")
sleep 1
hands pc api-key signal --fleet-id "$ID" --event build.finished --ref "$(rnd 32)"
expect "the laptop heard" "$(hands laptop api-key listen --fleet-id "$ID" --once | events)" "build.finished/home"
expect "the laptop heard again" "$(hands laptop api-key listen --fleet-id "$ID" --once | events)" ""
for _ in $(seq 1 40); do [ -s "$W/phone.out" ] && break; sleep 0.2; done
expect "the phone heard" "$(events <"$W/phone.out")" "build.finished/home"

echo "== 3. a stranger with a list of its own that names the phone"
SID="$(node stranger api-key-stranger --fleet-op genesis --fleet-yes | json "['fleet_id']")"
node stranger api-key-stranger --fleet-op add --fleet-device "${PUB[phone]}" --fleet-id "$SID" --fleet-yes >/dev/null
hands stranger api-key-stranger signal --fleet-id "$SID" --event door.unlocked
if hands stranger api-key-stranger signal --fleet-id "$ID" --event door.unlocked 2>/dev/null; then fail "another fleet's id was taken"; fi

echo "== 4. remote hands only for the machines on the list (ENW-37): a task of the laptop runs, a stranger's is refused"
printf '%s' '[{"intent":"click","app":"notepad","reversibility":"undoable"}]' >"$W/steps.json"
# Provider and requester use the one API key: the device list decides, not the account.
hands pc api-key serve --fleet-id "$ID" --apps notepad --os linux --steps "$W/steps.json" --dry-step-s 0 >"$W/serve.out" 2>"$W/serve.err" &
for _ in $(seq 1 40); do [ -s "$W/serve.out" ] && break; sleep 0.2; done
HP="$(awk 'NR==1{print $2}' "$W/serve.out")"
SERVE="$(pgrep -f "$W/p2phands serve" | head -1)" # the program itself, not the shell around the function
PIDS+=("$SERVE")
# task MACHINE: one request with that machine's key; prints its last status line. A refused task is an exit code of 1.
task() {
  P2P_HANDS_KEY_FILE="$W/api-key" timeout 60 "$W/p2phands" request --allow-http --requester-key "$W/$1/identity.key" \
    --provider "$HP" --node "${PUB[pc]}" --apps notepad --intents click --beat 2 2>&1 | sed -nE 's/.*(status=[a-z]+) steps=([0-9]+) error=(.*)/\1 steps=\2 error=\3/p' | tail -1 || true
}
expect "a task of the laptop" "$(task laptop)" "status=done steps=1 error=<nil>"
expect "a task of a stranger" "$(task stranger)" "status=refused steps=0 error=requester_not_allowed"

echo "== 5. the laptop is removed; the phone syncs, the thief does not"
node pc api-key --fleet-op remove --fleet-device "${PUB[laptop]}" --fleet-id "$ID" --fleet-yes >/dev/null
expect "the phone knows of removed machines" "$(node phone api-key --fleet-op sync --fleet-id "$ID" | json "['removed']")" 1
hands laptop api-key signal --fleet-id "$ID" --event all.quiet
hands pc api-key signal --fleet-id "$ID" --event alarm.armed
expect "the laptop heard after its removal" "$(hands laptop api-key listen --fleet-id "$ID" --once | events)" ""
expect "a task of the removed laptop" "$(task laptop)" "status=refused steps=0 error=requester_not_allowed"
expect "what serve said about the list" "$(cat "$W/serve.err")" "p2phands: tasks only from machines on the device list: 3 now, this one included"
kill -INT "$SERVE"
for _ in $(seq 1 40); do [ "$(wc -l <"$W/phone.out")" -ge 2 ] && break; sleep 0.2; done
sleep 1
expect "the phone heard in all" "$(events <"$W/phone.out")" "build.finished/home alarm.armed/home"
kill -INT "$PHONE"
for _ in $(seq 1 50); do kill -0 "$PHONE" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$PHONE" 2>/dev/null; then fail "listen goes on after Ctrl-C"; fi
if wait "$PHONE"; then echo "ok: listen ended by Ctrl-C with exit code 0"; else fail "listen ended with an error"; fi
expect "listen reported trouble" "$(cat "$W/phone.err")" ""
echo "a line of listen, without the id: $(head -1 "$W/phone.out" | python3 -I -c "import sys,json;d=json.load(sys.stdin);d.pop('id');d.pop('ref');print(json.dumps(d))")"
echo "what the gateway wrote about signals:"
grep "embodied body" "$W/gw.log" | sed -E 's/^[^e]*(embodied body)/  \1/; s/key [^ ]+/key .../'
echo "== smoke passed"
