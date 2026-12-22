# 2026-12-22_125504Z_fleet_b305603 — SHP-N1 node keeper: short check on the final commits after the second rebase (main gained no Go change)

- **Date (UTC) / duration:** 2026-12-22T12:55:04Z / 369.9 s
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** b3056037c7d34cfbae37606714cc3bfdf8b62ca9 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

After the full replay, main gained site, docs and HistoryTest commits only. This run checks the rebased final commits: gofmt, vet and build of both Go modules, go test -race of the packages the change touches (node: internal/fleet, internal/node, cmd/p2pnode, cmd/p2preach; gateway: internal/fleet, internal/gateway), API docs check, DCO check. It is not a full replay of the workflow.

## How it was run

bash /tmp/shpn1k/final.sh in the worktree, Go 1.27.5, GOFLAGS=-p=2.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (packages); exit code 0; duration 369.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash final.sh from the repository root (artifacts/final.sh)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/final.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125504Z_fleet_b305603`
