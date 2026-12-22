#!/usr/bin/env bash
# Live check: real gateway binary + real p2pnode binary over TLS, fleet log on.
set -euo pipefail
D="$(mktemp -d)"; trap 'kill "$GP" 2>/dev/null || true; rm -rf "$D"' EXIT
cd "$D"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" 2>/dev/null
(umask 077; openssl rand -hex 24 > key)
start() { GATEWAY_LISTEN=127.0.0.1:18443 GATEWAY_ADMIN_KEY="$(cat key)" GATEWAY_TLS_CERT=c.pem GATEWAY_TLS_KEY=k.pem GATEWAY_FLEET_LOG=on /tmp/fl/gateway > gw.log 2>&1 & GP=$!; for _ in $(seq 100); do curl -s --cacert c.pem https://localhost:18443/health >/dev/null && return; sleep .1; done; cat gw.log; exit 1; }
start
for n in phone laptop; do mkdir "$n"; /tmp/fl/p2pnode --keygen "$n/id.key" >/dev/null
 printf '{"node_name":"%s","gateway_url":"https://localhost:18443","gateway_id":"gw","gateway_public_key_hex":"%064d","identity_key_file":"[REDACTED:secret]","tls":{"ca_file":"%s/c.pem"}}' "$n" 0 "$D" "$n" "$D" > "$n/node.json"; done
F() { local n=$1; shift; /tmp/fl/p2pnode --config "$n/node.json" --fleet-api-key-file key --fleet-log "$n/fleet.json" "$@"; }
LP="$(/tmp/fl/p2pnode --fleet-op key --fleet-key laptop/id.key | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key_hex"])')"
ck() { python3 -c 'import json,sys;d=json.load(sys.stdin);print(sys.argv[1],{k:d.get(k) for k in ("ok","result","accepted","message")},"members",len((d.get("state") or {}).get("members",[])));sys.exit(0 if eval(sys.argv[2]) else 9)' "$@"; }
echo yes | F phone --fleet-op genesis --fleet-label mobile | ck genesis 'd["result"]=="accepted"'
echo yes | F phone --fleet-op add --fleet-device "$LP" --fleet-label work | ck add 'len(d["state"]["members"])==2'
F laptop --fleet-op sync | ck laptop-sync 'd["ok"] and d["state"]["head_seq"]==1'
kill "$GP"; wait "$GP" 2>/dev/null || true; start
F phone --fleet-op remove --fleet-device "$LP" --fleet-yes 2>/dev/null | ck remove-after-gateway-restart 'd["accepted"]==3 and len(d["state"]["members"])==1'
if F laptop --fleet-op label --fleet-device "$LP" --fleet-label home --fleet-yes >/dev/null 2>err; then echo "removed laptop signed"; exit 1; fi; grep -o signer_removed err
{ F phone --fleet-op show --fleet-id "$(printf "%064d" 1)" 2>&1 >/dev/null || true; } | grep "another fleet"
tail -3 gw.log; if grep -q "$(cat key)" gw.log; then echo LEAK; exit 1; fi
echo LIVE-OK
