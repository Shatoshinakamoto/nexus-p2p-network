# 2026-12-22_100151Z_reach_11c69fb — SHP-N15 port forwarding: CI replay of both Go modules and the real-binary forward check

- **Date (UTC) / duration:** 2026-12-22T10:01:51Z / 591.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 11c69fbe3769eabc4f4eb527c0cb67ebb6cd5b2b (plus uncommitted changes) / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

Plan row SHP-N15: p2preach serve --port-forward-*, forward, forwards list|close (internal/reach/portforward.go, portforwardadmin.go), after rebasing onto newest main.

## How it was run

gofmt, vet, go test -race -count=1 ./..., build and govulncheck v1.9.0 with Go 1.27.5 in both Go modules, the API-docs and DCO checks, then three real p2preach processes (relay, serve, forward) and a tiny HTTP server on loopback run as an unprivileged user: fetch through the forward, list, refusals (port not listed, unknown key, 0.0.0.0 bind, host in the port list), operator close, audit lines. C++, Rust, TypeScript, Python and Docker jobs were not run: the change is Go only. Windows was not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 14 (packages); exit code 0; duration 591.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash artifacts/replay.sh from the repository root (it calls artifacts/portfwd_e2e.sh; copy both to /tmp/shpn15 first)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/portfwd_e2e.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_100151Z_reach_11c69fb`
