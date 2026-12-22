#!/usr/bin/env bash
# SHP-N1 keeper check with the built p2pnode: machine A and machine B (two folders, two keys) keep the fleet log;
# A serves its copy on loopback, B syncs against it (no gateway); A removes a third device; B's next sync cuts it off.
set -euo pipefail
BIN="$1"; W="$(mktemp -d)"; trap 'kill "${SPID:-}" "${KPID:-}" 2>/dev/null || true; rm -rf "$W"' EXIT
umask 077
for d in a b c; do mkdir -p "$W/$d"; done
# An identity key file in the node's own format (a hex seed line, mode 0600), made fresh for this check.
keyfmt() { "$BIN" --fleet-op key --fleet-key "$1" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key_hex"])'; }
for d in a b c; do python3 - "$W/$d/identity.key" <<'PY'
import os,sys
open(os.open(sys.argv[1], os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600),'w').write(os.urandom(32).hex()+"\n")
PY
done
PB="$(keyfmt "$W/b/identity.key")"; PC="$(keyfmt "$W/c/identity.key")"
A() { "$BIN" --fleet-key "$W/a/identity.key" --fleet-log "$W/a/fleet.json" --fleet-yes "$@" 2>>"$W/a.err"; }
A --fleet-op genesis --fleet-label home >/dev/null
A --fleet-op add --fleet-device "$PB" --fleet-label work >/dev/null
A --fleet-op add --fleet-device "$PC" --fleet-label lab >/dev/null
ID="$("$BIN" --fleet-op devices --fleet-log "$W/a/fleet.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fleet_id"])')"
printf 'e2e-shared-token-%s\n' "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$W/token"
"$BIN" --fleet-op serve --fleet-log "$W/a/fleet.json" --fleet-id "$ID" --fleet-listen 127.0.0.1:0 --fleet-api-key-file "$W/token" > "$W/serve.out" 2>"$W/serve.err" &
SPID=$!
for i in $(seq 50); do grep -q listening "$W/serve.out" 2>/dev/null && break; sleep 0.1; done
ADDR="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["listening"])' "$W/serve.out")"
printf '{"node_name":"b","gateway_url":"https://unused.example.org","gateway_id":"gw-1","gateway_public_key_hex":"%s","identity_key_file":"%s"}\n' "$(printf 'ab%.0s' $(seq 32))" "$W/b/identity.key" > "$W/b/node.json"
B() { "$BIN" --config "$W/b/node.json" --fleet-log "$W/b/fleet.json" --fleet-gateway "http://$ADDR" --fleet-api-key-file "$W/token" "$@" 2>>"$W/b.err"; }
B --fleet-op sync --fleet-id "$ID" > "$W/s1.json"
python3 - "$W/s1.json" <<'PY'
import json,sys; o=json.load(open(sys.argv[1])); assert o["ok"] and o["pulled"]==3 and o["members"]==3, o; print("B caught up from A: 3 ops, 3 members")
PY
A --fleet-op remove --fleet-device "$PC" >/dev/null
# keep is started directly (not through the B function), so that the signal reaches p2pnode itself.
"$BIN" --config "$W/b/node.json" --fleet-log "$W/b/fleet.json" --fleet-gateway "http://$ADDR" --fleet-api-key-file "$W/token" \
  --fleet-op keep --fleet-interval 30s > "$W/keep.out" 2>>"$W/b.err" & KPID=$!
for i in $(seq 50); do [ -s "$W/keep.out" ] && break; sleep 0.1; done; kill -TERM $KPID; wait $KPID
python3 - "$W/keep.out" "$W/b.err" <<'PY'
import json,sys; o=json.loads(open(sys.argv[1]).readline()); assert o["ok"] and o["pulled"]==1 and o["members"]==2 and len(o["removed_now"])==1, o
assert "device_removed device=" in open(sys.argv[2]).read(); print("B keep round: removal applied, 2 members; keep stopped on SIGTERM")
PY
"$BIN" --fleet-op devices --fleet-log "$W/b/fleet.json" --fleet-label work | python3 -c 'import json,sys; o=json.load(sys.stdin); assert len(o["devices"])==1 and len(o["removed"])==1, o; print("B devices --fleet-label work: 1 device, 1 removed key listed")'
test "$(stat -c %a "$W/b/fleet.json")" = 600 && echo "B log file mode 600"
kill -TERM $SPID; wait $SPID && echo "serve stopped on SIGTERM, exit 0"
echo E2E-OK
