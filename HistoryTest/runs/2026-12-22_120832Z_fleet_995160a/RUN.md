# 2026-12-22_120832Z_fleet_995160a — SHP-N1 node keeper: CI go job for both Go modules, SAST job, Windows cross-build, real-binary two-machine check

- **Date (UTC) / duration:** 2026-12-22T12:08:32Z / 756.3 s
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** 995160a97a1db2ee494c2c64cf59daec3da07454 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

Local replay of the GitHub Actions go job for both Go modules (gofmt, vet, go test -race, build, govulncheck v1.9.0), the API docs check, the DCO check and the sast job (Bandit 1.9.4, gosec v2.30.0, Semgrep 1.184.0, scripts/sast_gate.py), on the commit that adds the node-side fleet log keeper (internal/fleet/keeper.go), the sync round (node.FleetSync), the loopback carrier (p2pnode --fleet-op serve), --fleet-op devices and keep, and GET /v1/fleet/log?removes=1 on the gateway. Then the built p2pnode: two machines (two folders, two fresh keys) exchange the log with no gateway, a removal reaches the second machine in a keep round, devices reads it.

## How it was run

bash /tmp/shpn1k/replay.sh in the worktree, Go 1.27.5 (GOTOOLCHAIN), GOFLAGS=-p=2. The C++ and Docker jobs were not replayed: the change is Go and docs only. Scanners at the versions the workflow pins, installed outside the repository. The Windows step only cross-compiles and vets (GOOS=windows); nothing ran on Windows. The real-binary check uses a loopback port directly, not a reach port forward through a relay.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 1; duration 756.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120832Z_fleet_995160a`
