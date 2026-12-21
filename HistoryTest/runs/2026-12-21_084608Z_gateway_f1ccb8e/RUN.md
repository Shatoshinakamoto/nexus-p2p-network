# 2026-12-21_084608Z_gateway_f1ccb8e — Mainline DHT (BEP-5) codec + routing table

- **Date (UTC) / duration:** 2026-12-21T08:46:08Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f1ccb8e47 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

dependency-free bencode codec, node id/XOR/compact-contact parsing, k-bucket routing table, KRPC messages (ping/find_node/get_peers/announce_peer + response/error); bounded fail-closed parsing of untrusted datagrams

## How it was run

GOTOOLCHAIN=go1.27.5 GOFLAGS=-mod=mod go test -race ./internal/dht/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 GOFLAGS=-mod=mod go test -race ./internal/dht/

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_084608Z_gateway_f1ccb8e`
