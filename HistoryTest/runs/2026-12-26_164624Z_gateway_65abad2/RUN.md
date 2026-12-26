# 2026-12-26_164624Z_gateway_65abad2 — Gateway: full Go suite after merging main 817 and 827

- **Date (UTC) / duration:** 2026-12-26T16:46:24Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 65abad21bdc7f735fb39ba925a846d23cb202f21 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

go test ./... -json in P2P-AI-Gateways/Go, Go 1.27.5, at the merge commit; the commit after it changes no Go file

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2605, failed 0, skipped 20.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `65abad21bdc7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gw.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164624Z_gateway_65abad2`
