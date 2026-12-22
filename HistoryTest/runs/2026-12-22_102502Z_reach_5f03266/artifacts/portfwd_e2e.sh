#!/usr/bin/env bash
# SHP-N15 real-binary check: three p2preach processes (relay, serve with the port-forward service, forward) plus a
# tiny HTTP server as the "remote dev server"; curl fetches through the forward; then the refusals and the close.
# Usage: portfwd_e2e.sh <path to p2preach binary>   (run as an ordinary user; p2preach refuses root)
# Security: loopback only, throwaway keys and certificate in a private temp folder (mktemp -d, mode 700), removed at
# the end; every child process is stopped by its own pid.
set -euo pipefail
BIN="$1"
W="$(mktemp -d)"; chmod 700 "$W"
pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
pass=0; fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }

RP="$(port)"; DP="$(port)"; XP="$(port)"; LP="$(port)"; LP2="$(port)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$W/key.pem" -out "$W/cert.pem" >/dev/null 2>&1
chmod 600 "$W/key.pem"
"$BIN" keygen --public-key --out "$W/gw.key" > "$W/gw.txt"
"$BIN" keygen --public-key --out "$W/dev.key" > "$W/dev.txt"
"$BIN" keygen --public-key --out "$W/stranger.key" > "$W/stranger.txt"
pub() { sed -n 3p "$1"; }
gid() { sed -n 1p "$1"; }
GWPUB="$(pub "$W/gw.txt")"; DEVPUB="$(pub "$W/dev.txt")"; GWID="$(gid "$W/gw.txt")"; DEVID="$(gid "$W/dev.txt")"
printf '# devices that may open forwards\n%s\n' "$DEVPUB" > "$W/forward-keys"

# The remote dev server (listed) and another local service the operator did not list.
mkdir "$W/www" "$W/private"; echo "dev server page" > "$W/www/index.html"; echo "not for forwarding" > "$W/private/index.html"
python3 -m http.server "$DP" --bind 127.0.0.1 --directory "$W/www" >/dev/null 2>&1 & pids+=($!)
python3 -m http.server "$XP" --bind 127.0.0.1 --directory "$W/private" >/dev/null 2>&1 & pids+=($!)

URL="https://127.0.0.1:$RP/"
"$BIN" relay --listen "127.0.0.1:$RP" --name 127.0.0.1 --cert "$W/cert.pem" --key "$W/key.pem" 2> "$W/relay.log" & pids+=($!)
sleep 0.5
"$BIN" serve --relay "$URL" --key-file "$W/gw.key" --ca "$W/cert.pem" --allow-private-relay --punch=false \
  --port-forward-ports "$DP" --port-forward-keys "$W/forward-keys" --port-forward-admin "$W/fwd.sock" 2> "$W/serve.log" & pids+=($!)
SERVE=$!
sleep 1
COMMON=(--relay "$URL" --to "$GWID.reach.p2p-ai.invalid:4700" --ca "$W/cert.pem" --allow-private-relay --punch=false --server-key "$GWPUB")
"$BIN" forward "${COMMON[@]}" --remote-port "$DP" --device-key-file "$W/dev.key" --listen "127.0.0.1:$LP" 2> "$W/forward.log" & pids+=($!)
FWD=$!
for _ in $(seq 1 50); do grep -q " open: " "$W/forward.log" && break; sleep 0.1; done

check "fetch the dev server's page through the forward" '[ "$(curl -s --max-time 5 "http://127.0.0.1:$LP/")" = "dev server page" ]'
check "the local listener is bound to loopback only" 'python3 - "$LP" <<PY
import socket,sys
s=socket.socket(); s.settimeout(1)
ips=[a[4][0] for a in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET) if not a[4][0].startswith("127.")]
ok=True
for ip in set(ips):
    try:
        s=socket.socket(); s.settimeout(1); s.connect((ip,int(sys.argv[1]))); ok=False
    except OSError: pass
sys.exit(0 if ok else 1)
PY'
"$BIN" forwards list --admin "$W/fwd.sock" > "$W/list.txt"
"$BIN" forwards list --admin "$W/fwd.sock" --json > "$W/list.json"
FID="$(grep -Eo '^[0-9a-f]{32}' "$W/list.txt" | head -1)"
check "forwards list shows the forward with the key id that opened it" 'grep -q "$DEVID" "$W/list.txt" && [ -n "$FID" ]'
check "forwards list --json has key_id, port and an opened time" 'python3 - "$W/list.json" "$DEVID" "$DP" <<PY
import json,sys,datetime
l=json.load(open(sys.argv[1])); f=l[0]
assert len(l)==1 and f["key_id"]==sys.argv[2] and f["port"]==int(sys.argv[3]) and f["opened"].startswith(str(datetime.datetime.now(datetime.timezone.utc).year))
PY'
check "the admin socket is mode 600" '[ "$(stat -c %a "$W/fwd.sock")" = "600" ]'

set +e
"$BIN" forward "${COMMON[@]}" --remote-port "$XP" --device-key-file "$W/dev.key" --listen "127.0.0.1:$LP2" 2> "$W/r1.log"; c1=$?
"$BIN" forward "${COMMON[@]}" --remote-port "$DP" --device-key-file "$W/stranger.key" --listen "127.0.0.1:$LP2" 2> "$W/r2.log"; c2=$?
"$BIN" forward "${COMMON[@]}" --remote-port "$DP" --device-key-file "$W/dev.key" --listen "0.0.0.0:$LP2" 2> "$W/r3.log"; c3=$?
"$BIN" serve --relay "$URL" --key-file "$W/gw.key" --ca "$W/cert.pem" --allow-private-relay --port-forward-ports "[REDACTED:private-ip]:22" \
  --port-forward-keys "$W/forward-keys" 2> "$W/r4.log"; c4=$?
set -e
check "a port that is not on the allow-list is refused (port_not_allowed, exit 1)" '[ $c1 = 1 ] && grep -q "forward refused (port_not_allowed)" "$W/r1.log"'
check "a key that is not on the list is refused (unknown_key, exit 1)" '[ $c2 = 1 ] && grep -q "forward refused (unknown_key)" "$W/r2.log"'
check "binding 0.0.0.0 is refused (exit 2)" '[ $c3 = 2 ] && grep -q "loopback" "$W/r3.log"'
check "a host in the port allow-list is refused (exit 2)" '[ $c4 = 2 ]'

"$BIN" forwards close --admin "$W/fwd.sock" "$FID" > "$W/close.txt"
set +e; wait "$FWD"; cf=$?; set -e
check "forwards close ends the forward; the device command exits 1" '[ "$(cat "$W/close.txt")" = "closed" ] && [ $cf = 1 ]'
check "after the close nothing answers on the local port" '! curl -s --max-time 2 "http://127.0.0.1:$LP/" >/dev/null'
check "audit lines: open, refusals and operator close with the key id" 'grep -q "reach portfwd kind=open outcome=ok forward=$FID key=$DEVID port=$DP" "$W/serve.log" && grep -q "outcome=refused reason=port_not_allowed key=$DEVID" "$W/serve.log" && grep -q "outcome=refused reason=unknown_key" "$W/serve.log" && grep -q "kind=close reason=operator forward=$FID key=$DEVID" "$W/serve.log"'
check "the relay log has no payload and no forward data" '! grep -q "dev server page" "$W/relay.log"'
kill "$SERVE"; set +e; wait "$SERVE"; set -e
check "the admin socket is removed when the agent stops" '[ ! -e "$W/fwd.sock" ]'
echo "--- serve audit lines (ids are throwaway test keys)"; grep "portfwd" "$W/serve.log" | sed -E 's/^[0-9/]+ [0-9:]+ //' || true
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
