#!/usr/bin/env bash
# relay_directory_e2e.sh -- the signed relay list (SHP-N4) and the fleet-log allow-list (SHP-N1/N2) with the real
# p2preach and p2pnode binaries on this computer (docs/features/relay-directory.md section 8).
#
# What it does: starts three real TLS relays, signs a relays.json that lists them (one with a wrong pin) and a fourth
# that is not running, holds one node on all of them with `serve --relays-file --dial-allow-fleet`, dials it as two fleet
# devices and as a stranger, then removes one device from the fleet and one relay from the list and checks that exactly
# the right live sessions end. Prints PASS or FAIL lines and exits 1 on any FAIL.
#
# Usage: scripts/real/relay_directory_e2e.sh BIN_DIR      (BIN_DIR holds the built p2preach and p2pnode)
# Run it as an ordinary user: p2preach refuses root.
#
# Security: loopback only (CWE-441); every key is made here, in a private temporary folder that is deleted at the end,
# and is used for nothing else (CWE-377, CWE-732); no secret is printed. Dependencies: bash, python3, coreutils.
set -euo pipefail

BIN="${1:?usage: relay_directory_e2e.sh BIN_DIR}"
W="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf -- "$W"
}
trap cleanup EXIT
FAILED=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
# refuses WHAT TEXT COMMAND...: the command must fail and say TEXT.
refuses() {
  local what="$1" text="$2" out; shift 2
  if out="$(timeout 10 "$@" 2>&1)"; then bad "$what (accepted)"; return; fi
  if [[ "$out" == *"$text"* ]]; then ok "$what: $text"; else bad "$what: $out"; fi
}
R="$BIN/p2preach"
N="$BIN/p2pnode"

# A TCP echo server and a client that keeps one session open: it writes "up" to its state file after the first echo and
# "down" when the session ends.
cat > "$W/tcp.py" <<'PY'
import socket, sys, threading, time
mode, port = sys.argv[1], int(sys.argv[2])
if mode == "ports":
    s = [socket.create_server(("127.0.0.1", 0)) for _ in range(port)]
    print(*[x.getsockname()[1] for x in s])
elif mode == "echo":
    def pump(c):
        with c:
            while b := c.recv(4096):
                c.sendall(b)
    s = socket.create_server(("127.0.0.1", port))
    while True:
        threading.Thread(target=pump, args=(s.accept()[0],), daemon=True).start()
else:  # hold: connect until an echo works (at most 15 s), then keep the session
    state = sys.argv[3]
    end = time.time() + 15
    while time.time() < end:
        try:
            c = socket.create_connection(("127.0.0.1", port), 2)
            c.settimeout(3)
            c.sendall(b"ping")
            if c.recv(4) == b"ping":
                break
        except OSError:
            pass
        time.sleep(0.2)
    else:
        open(state, "w").write("never")
        sys.exit(0)
    open(state, "w").write("up")
    try:
        while True:
            time.sleep(0.2)
            c.sendall(b"ping")
            if not c.recv(4):
                break
    except OSError:
        pass
    open(state, "w").write("down")
PY
read -r P1 P2 P3 P4 PE A1 A2 B1 B2 S1 W3 <<<"$(python3 "$W/tcp.py" ports 11)"
state_is() { # NAME WANT: within 20 s
  for _ in $(seq 100); do [[ "$(cat "$W/$1.state" 2>/dev/null)" == "$2" ]] && return 0; sleep 0.2; done
  return 1
}
logged() { # FILE TEXT: within 20 s
  for _ in $(seq 100); do grep -qF -- "$2" "$W/$1" 2>/dev/null && return 0; sleep 0.2; done
  return 1
}

"$R" version
python3 "$W/tcp.py" echo "$PE" & PIDS+=($!)

# 1. Relays: each makes its own certificate and logs its pin.
i=0
for port in "$P1" "$P2" "$P3"; do
  i=$((i + 1))
  "$R" relay --listen "127.0.0.1:$port" --name "relay$i.test" --self-signed "$W/relay$i" --stun=false \
    --dial-allow-list on 2> "$W/relay$i.log" & PIDS+=($!)
  logged "relay$i.log" "spki_sha256=" || bad "relay $i did not start"
done
pin() { "$R" relays pin --cert "$W/relay$1/relay-cert.pem"; }
check "the relay logs the pin that 'relays pin' prints" grep -qF "$(pin 1)" "$W/relay1.log"

# 2. The publisher signs version 1: relay 4 is down, relay 3 has relay 1's pin.
PUBKEY="$("$R" relays keygen --out "$W/publisher.key")"
entry() { printf '{"name":"relay%s.test","address":"127.0.0.1:%s","spki_sha256":"%s"}' "$1" "$2" "$3"; }
echo "{\"relays\":[$(entry 4 "$P4" "$(pin 1)"),$(entry 3 "$P3" "$(pin 1)"),$(entry 1 "$P1" "$(pin 1)"),$(entry 2 "$P2" "$(pin 2)")]}" > "$W/draft1.json"
echo "{\"relays\":[$(entry 2 "$P2" "$(pin 2)")]}" > "$W/draft2.json"
sign() { "$R" relays sign --key-file "$W/publisher.key" --in "$1" --out "$W/relays.json" --allow-private-relay "${@:2}"; }
sign "$W/draft1.json" --version 1
"$R" relays show --file "$W/relays.json" --publisher "$PUBKEY" --allow-private-relay
cp "$W/relays.json" "$W/v1.json"

# 3. The fleet: the node starts it and adds a laptop and a phone, offline, with the real signer.
for k in node laptop phone stranger; do "$R" keygen --out "$W/$k.key" > "$W/$k.id" 2>/dev/null; done
fleet() { "$N" --fleet-op "$1" --fleet-key "$W/node.key" --fleet-log "$W/fleet.json" --fleet-yes "${@:2}" >> "$W/fleet.out" 2>&1; }
hexkey() { "$N" --fleet-op key --fleet-key "$W/$1.key" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key_hex"])'; }
fleet genesis --fleet-label home
fleet add --fleet-device "$(hexkey laptop)" --fleet-label work
fleet add --fleet-device "$(hexkey phone)" --fleet-label mobile
FLEET="$("$N" --fleet-op show --fleet-log "$W/fleet.json" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["fleet_id"])')"

LIST=(--relays-file "$W/relays.json" --relays-key "$PUBKEY" --allow-private-relay)
SERVE=(serve --key-file "$W/node.key" --forward "8090=127.0.0.1:$PE" --dial-allow-fleet "$W/fleet.json" --dial-allow-fleet-id "$FLEET" "${LIST[@]}")
"$R" "${SERVE[@]}" 2> "$W/serve.log" & SERVE_PID=$!; PIDS+=("$SERVE_PID")
TO="$(sed -n 2p "$W/node.id"):8090"
TOKEY="$("$R" keygen --out "$W/node.key" --public-key | sed -n 3p)"
dial() { # DEVICE PORT RELAY NAME
  "$R" dial --listen "127.0.0.1:$2" --to "$TO" --to-key "$TOKEY" --dialer-key-file "$W/$1.key" --to-relays "$3" \
    --relays-seen "$W/$4.seen" "${LIST[@]}" 2> "$W/$4.log" & PIDS+=($!)
  python3 "$W/tcp.py" hold "$2" "$W/$4.state" & PIDS+=($!)
}
dial laptop "$A1" relay1.test laptop1
dial laptop "$A2" relay2.test laptop2
dial phone "$B1" relay4.test,relay3.test,relay1.test phone1
dial phone "$B2" relay2.test phone2
dial stranger "$S1" relay1.test,relay2.test stranger
dial laptop "$W3" relay3.test wrongpin
check "laptop reaches the node through relay 1" state_is laptop1 up
check "laptop reaches the node through relay 2" state_is laptop2 up
check "phone passes over the dead and the wrongly pinned relay to relay 1" state_is phone1 up
check "phone reaches the node through relay 2" state_is phone2 up
check "stranger never gets through" state_is stranger never
check "stranger hears offline" logged stranger.log "reach: target offline"
check "a wrongly pinned relay never carries a session" state_is wrongpin never
check "the dialer says why" logged wrongpin.log "does not match its pin"
check "the node refuses the wrongly pinned relay too" logged serve.log "does not match its pin"

# 4. The laptop is removed from the fleet: its sessions end on both relays, the phone's stay.
fleet remove --fleet-device "$(hexkey laptop)"
kill -HUP "$SERVE_PID"
check "removed laptop: session on relay 1 ends" state_is laptop1 down
check "removed laptop: session on relay 2 ends" state_is laptop2 down
sleep 1
check "phone session on relay 1 stays" state_is phone1 up
check "phone session on relay 2 stays" state_is phone2 up

# 5. Version 2 drops relay 1: only that relay's session ends.
sign "$W/draft2.json"
kill -HUP "$SERVE_PID"
check "relay 1 left the list: its session ends" state_is phone1 down
sleep 1
check "the session on relay 2 stays" state_is phone2 up

# 6. Refusals at start: older list, tampered list, other publisher, other fleet, root of trust missing.
cp "$W/v1.json" "$W/relays.json"
refuses "older list" "older than one already seen" "$R" "${SERVE[@]}"
sed 's/relay2.test/relay9.test/' "$W/v1.json" > "$W/relays.json"
refuses "tampered list" "not signed by the configured publisher" "$R" "${SERVE[@]}"
cp "$W/v1.json" "$W/relays.json"
refuses "another publisher" "not signed by the configured publisher" "$R" serve --key-file "$W/node.key" --forward "8090=127.0.0.1:$PE" \
  --relays-file "$W/relays.json" --relays-key "$TOKEY" --relays-seen "$W/x.seen" --allow-private-relay
refuses "loopback relays without the switch" "address is not public" "$R" serve --key-file "$W/node.key" --forward "8090=127.0.0.1:$PE" \
  --relays-file "$W/relays.json" --relays-key "$PUBKEY" --relays-seen "$W/x.seen"
if grep -rqF -f "$W/publisher.key" "$W"/*.log "$W/relays.json" "$W/fleet.out"; then bad "a private key appears in a log"; else ok "no private key in logs or list"; fi
if grep -q "127.0.0.1" "$W"/relay?.log && grep "dialk" "$W"/relay?.log | grep -q "127.0.0.1"; then bad "a dial's address appears in a relay log"; else ok "no dialer address in relay logs"; fi
echo "--- node agent log"
cat "$W/serve.log"
exit "$FAILED"
