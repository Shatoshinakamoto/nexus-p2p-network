#!/usr/bin/env bash
# embodied_hands_smoke.sh -- real-process smoke test of remote hands (EMB-43, ENW-6): builds the Go gateway and
# p2phands, starts a local gateway with GATEWAY_EMBODIED_HANDS=on, runs (1) a dry provider + requester to "done" and
# (2) an exec provider whose executor is a small Python program, with the requester's heartbeats stopped so the lease
# lapses (dead-man stop). Prints both transcripts. Linux/macOS, developer machines and CI only.
#
# Security: plain HTTP on 127.0.0.1 only (GATEWAY_ALLOW_INSECURE_HTTP, INSECURE, DEV ONLY: loopback test); all secrets
# are random per run, kept in a mktemp folder with umask 077 and never printed; the folder and the gateway are removed
# on exit (trap). No shell is used by p2phands to start the executor.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
GW_PID=""
cleanup() { if [ -n "$GW_PID" ]; then kill "$GW_PID" 2>/dev/null || true; fi; rm -rf "$W"; }
trap cleanup EXIT
PORT="${EMBODIED_SMOKE_PORT:-18931}"
URL="http://127.0.0.1:${PORT}"
rnd() { python3 -I -c "import secrets,sys;print(secrets.token_hex(int(sys.argv[1])))" "$1"; }

(cd "$ROOT/P2P-AI-Gateways/Go" && go build -o "$W/gateway" ./cmd/gateway)
(cd "$ROOT/P2P-AI-Nodes/Go" && go build -o "$W/p2phands" ./cmd/p2phands)
ADMIN="$(rnd 24)"
GATEWAY_LISTEN="127.0.0.1:${PORT}" GATEWAY_ALLOW_INSECURE_HTTP=true GATEWAY_ADMIN_KEY="$ADMIN" \
  GATEWAY_SIGNING_KEY="$(rnd 32)" GATEWAY_ENROLL_TOKEN="$(rnd 24)" GATEWAY_EMBODIED_HANDS=on \
  GATEWAY_STATE_FILE="$W/state.json" GATEWAY_ATTACHMENT_DIR="$W/att" GATEWAY_WORKSPACE_DIR="$W/ws" \
  "$W/gateway" >"$W/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 50); do curl -fsS "$URL/health" >/dev/null 2>&1 && break; sleep 0.2; done

mkkey() {
  curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' --data "{\"name\":\"$1\"}" \
    "$URL/v1/admin/keys" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['key'])"
}
mkkey prov >"$W/prov.key"
mkkey req >"$W/req.key"
"$W/p2phands" keygen --out "$W/node.seed" >"$W/node.pub"
"$W/p2phands" keygen --out "$W/req.seed" >/dev/null
NODE="$(cat "$W/node.pub")"
printf '%s' '[{"intent":"navigate","app":"notepad","reversibility":"undoable"},{"intent":"click","app":"notepad","reversibility":"undoable"},{"intent":"click","app":"notepad","reversibility":"undoable"}]' >"$W/steps.json"
cat >"$W/exec.py" <<'PY'
import sys, json, time
task = json.loads(sys.stdin.readline())
for i in range(6):
    print(json.dumps({"step": {"intent": "click", "app": "notepad", "reversibility": "undoable"}}), flush=True)
    ans = json.loads(sys.stdin.readline())
    if not ans.get("ok"):
        sys.stderr.write("executor: stopped by gate: %s\n" % ans.get("error")); sys.exit(0)
    sys.stderr.write("executor: step %d done (skill=%s)\n" % (i + 1, task.get("skill")))
    time.sleep(3)
print(json.dumps({"done": True, "receipt_digest": "ab" * 32}), flush=True)
PY
export P2P_HANDS_GATEWAY="$URL"

echo "== 1. dry provider, requester beats: expect done"
P2P_HANDS_KEY_FILE="$W/prov.key" "$W/p2phands" serve --allow-http --node-key "$W/node.seed" --apps notepad \
  --sandboxes vm --os linux --executor dry --steps "$W/steps.json" --once >"$W/prov1.log" 2>&1 &
P1=$!
sleep 1
HP="$(head -1 "$W/prov1.log" | awk '{print $2}')"
P2P_HANDS_KEY_FILE="$W/req.key" timeout 60 "$W/p2phands" request --allow-http --requester-key "$W/req.seed" \
  --provider "$HP" --node "$NODE" --apps notepad --intents navigate,click --beat 2
wait "$P1" || true
cat "$W/prov1.log"

echo "== 2. exec provider, heartbeats stop after 1 s, lease 10 s: expect stopped lease_lapsed"
P2P_HANDS_KEY_FILE="$W/prov.key" "$W/p2phands" serve --allow-http --node-key "$W/node.seed" --apps notepad \
  --sandboxes vm --os linux --executor exec --exec "$(command -v python3)" --exec-arg -I --exec-arg "$W/exec.py" \
  --once >"$W/prov2.log" 2>&1 &
P2=$!
sleep 1
HP="$(head -1 "$W/prov2.log" | awk '{print $2}')"
set +e
P2P_HANDS_KEY_FILE="$W/req.key" timeout 60 "$W/p2phands" request --allow-http --requester-key "$W/req.seed" \
  --provider "$HP" --node "$NODE" --apps notepad --intents navigate,click --lease 10 --beat 2 --stop-beats-after 1 \
  --pack "pk_$(printf 'ab%.0s' $(seq 1 16))" --skill save_as
RC=$?
set -e
wait "$P2" || true
cat "$W/prov2.log"
if [ "$RC" -ne 1 ] || ! grep -q "handled 1 task" "$W/prov2.log"; then echo "FAIL: dead-man case did not stop as expected"; exit 1; fi
echo "== smoke passed"
