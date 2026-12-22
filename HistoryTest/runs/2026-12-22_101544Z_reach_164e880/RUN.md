# 2026-12-22_101544Z_reach_164e880 — SHP-N15 port forwarding: CI replay and real-binary check again on newest main

- **Date (UTC) / duration:** 2026-12-22T10:15:44Z / 514.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 164e880f94c6cfddd43d8190c48458ec9d66866d / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

SHP-N15 after rebasing onto newer Go changes on main (benchmark relay, NBS-35/36). Same code as run 2026-12-22_100151Z_reach_11c69fb, whose commit 11c69fb is 4a0a76d after this rebase.

## How it was run

gofmt, vet, go test -race -count=1 ./..., build and govulncheck v1.9.0 with Go 1.27.5 in both Go modules, the API-docs and DCO checks, then three real p2preach processes and a tiny HTTP server on loopback as an unprivileged user. C++, Rust, TypeScript, Python and Docker jobs were not run: the change is Go only. Windows was not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 14 (packages); exit code 0; duration 514.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101544Z_reach_164e880`
