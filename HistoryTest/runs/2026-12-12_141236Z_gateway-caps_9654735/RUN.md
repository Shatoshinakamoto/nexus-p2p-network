# 2026-12-12_141236Z_gateway-caps_9654735 — Gateway caps, tier prompt check, ETA (PRC-F-35, F-38, G-06, G-08)

- **Date (UTC) / duration:** 2026-12-12T14:12:36Z / 158.2 s
- **Requested by / task or thread:** agent
- **Commit / branch / PR:** 965473537bedf5e32c190d4fa87a1a2c0729160b (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway-caps (unit test)
- **Machine:** cloud container

## What was tested and why

New request/project caps with pre-dispatch check, tier-note prompt check, measured ETA in the p2p status comment; hostile and edge cases

## How it was run

go test ./... in P2P-AI-Gateways/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 6 (packages); exit code 0; duration 158.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141236Z_gateway-caps_9654735`
