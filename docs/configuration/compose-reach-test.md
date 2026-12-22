# `deploy/compose.reach-test.yml` (TEST ONLY)

Location: `deploy/compose.reach-test.yml`. Format: Docker Compose. Load order: used alone with `-p reachtest`.
Reload: `down -v`, then `up -d`. It proves the relay path of ADR-026 phase 1 in containers
([commands/p2preach.md](../commands/p2preach.md)). **Never deploy it**: it uses throwaway keys and a stand-in gateway.

## What runs

| Service | Image | What it does | Security |
|---|---|---|---|
| `relay` | `p2p-ai/reach:dev` | `p2preach relay` for `relay.test` | non-root 10008, no capabilities, read-only root, no new privileges, 64 MB |
| `key-init` | `p2p-ai/node:go` | one-shot: copies `gw.key` into a volume as 0600 owned by 10008 (bind mounts from Windows show 0777, which the agent refuses) | runs as root once, no network (`network_mode: none`); TEST ONLY |
| `gw-agent` | `p2p-ai/reach:dev` | `p2preach serve`; forwards port 8090 to the stand-in gateway (the relay's own TLS port, whose certificate also lists the relay name) | as `relay` |
| `egress` | `p2p-ai/egress:dev` | p2pegress mode gateway with `P2P_EGRESS_REACH_RELAYS`, and `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1` because the relay has a private address on the Compose network; published on `127.0.0.1:13128` only | as `relay`, UID 10006 |

## Keys

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `REACH_TEST_DIR` | path | none | a folder with `relay.pem`, `relay.key`, `gw.key` | yes | throwaway test material, mounted read-only | never put real keys here |
| `REACH_TEST_ID` | 40 hex | none | the gateway id of `gw.key` (first 20 bytes of SHA-256 of its public key) | yes | the target `<id>.reach.p2p-ai.invalid:8090` | |

## Example

```
# Throwaway material (bash, OpenSSL 3).
python3 -c "import os;print(os.urandom(32).hex())" > t/gw.key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=relay.test \
  -addext "subjectAltName=DNS:relay.test,DNS:$ID.reach.p2p-ai.invalid" -keyout t/relay.key -out t/relay.pem
REACH_TEST_DIR=$PWD/t REACH_TEST_ID=$ID docker compose -p reachtest -f deploy/compose.reach-test.yml up -d --build
curl -v --cacert t/relay.pem -x http://127.0.0.1:13128 https://$ID.reach.p2p-ai.invalid:8090/
docker compose -p reachtest -f deploy/compose.reach-test.yml down -v
```

Expected: `200 Connection established`, the TLS handshake verified for the relay name, then an empty reply (the
stand-in is not an HTTP server). Evidence: [run](../../HistoryTest/runs/2026-11-16_164130Z_reach_a211f5d/RUN.md).
