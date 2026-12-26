# 2026-12-26_163844Z_fleet-ci_e2d27f8 — My fleet as local CI runners (SHP-N14) and the dispatch client (SHP-N6), final code

- **Date (UTC) / duration:** 2026-12-26T16:38:44Z / 347.5 s
- **Requested by / task or thread:** SHP-N14 worker
- **Commit / branch / PR:** e2d27f8ee002921688cdbb316e74d6472ac3b68e (plus uncommitted changes) / claude/shp-net-ci
- **Area / components under test:** fleet-ci (unit test)
- **Machine:** cloud container

## What was tested and why

The same as 2026-12-26_162543Z_fleet-ci_bfef2ce, again because the code changed after it: a relative folder for the runner broke the native sandbox. The changed Go packages: the signed dispatch client of p2pnode, and the runner, queue, signed result and commands of p2pnode --ci-op, with hostile tests: strangers, removed devices, unknown checks, injection in names, replayed and changed results, limits on time, output, disk and processes, surviving children, two askers at once, a killed runner, and the real programs through a relay.

## How it was run

artifacts/check.sh: go build, go vet for Linux, Windows and macOS, pinned gofmt, go test -race -count=1 -p 2, gosec v2.31.0 (the version in ci-cd.yml) for three systems with the baseline gate. The native sandbox test uses p2p-nativebox built from this repository. Only documentation files were not committed yet.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 8 (tests); exit code 0; duration 347.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash artifacts/check.sh REPOSITORY GOSEC NATIVEBOX

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163844Z_fleet-ci_e2d27f8`
