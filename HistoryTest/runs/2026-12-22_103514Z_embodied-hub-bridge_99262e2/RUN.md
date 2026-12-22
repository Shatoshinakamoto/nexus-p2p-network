# 2026-12-22_103514Z_embodied-hub-bridge_99262e2 — Embodied packs joined to the community hub (ENW-21)

- **Date (UTC) / duration:** 2026-12-22T10:35:14Z / 207.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 99262e26a62f43131b157076f34a2bcdb65dbb44 / not recorded
- **Area / components under test:** embodied-hub-bridge (integration test)
- **Machine:** cloud container

## What was tested and why

Join of hub pack listings to commons packs, GET /v1/embodied/hub, hub field on pack rows; full gateway package

## How it was run

go vet (linux + GOOS=windows) and go test -count=1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 92, failed 0, skipped 0 (tests); exit code 0; duration 207.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_103514Z_embodied-hub-bridge_99262e2`
