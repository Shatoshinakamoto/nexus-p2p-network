# 2026-12-22_123639Z_fleet_60d51cc — SHP-N1 node keeper after rebasing onto main (ENW-27, NBS-36 restore): CI go job, SAST job, Windows cross-build, real-bin

- **Date (UTC) / duration:** 2026-12-22T12:36:39Z / 715.6 s
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** 60d51cc02bd8a87dba3b1b7c17eb44053125b586 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

The same replay as 2026-12-22_120832Z_fleet_995160a, after rebasing the keeper commits onto the newest origin/main (which brought ENW-27 gateway reputation changes and the NBS-36 restore): gofmt, vet, go test -race, build and govulncheck v1.9.0 for both Go modules, API docs check, DCO check, the sast job (Bandit 1.9.4, gosec v2.30.0, Semgrep 1.184.0, scripts/sast_gate.py), Windows cross-build and vet of the keeper, and the built p2pnode two-machine check with no gateway.

## How it was run

bash /tmp/shpn1k/replay.sh in the worktree, Go 1.27.5 (GOTOOLCHAIN), GOFLAGS=-p=2. The C++ and Docker jobs were not replayed: the change is Go and docs only. Nothing ran on Windows. The real-binary check uses a loopback port directly, not a reach port forward through a relay.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 1; duration 715.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

bash replay.sh from the repository root (artifacts/replay.sh; it needs artifacts/e2e.sh at /tmp/shpn1k and the scanners installed)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/e2e.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_123639Z_fleet_60d51cc`
