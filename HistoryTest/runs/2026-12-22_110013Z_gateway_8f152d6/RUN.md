# 2026-12-22_110013Z_gateway_8f152d6 — SHP-N6 fleet dispatch slice and SHP-N15 TLS follow-up: CI go job, SAST job and real-binary port forward check

- **Date (UTC) / duration:** 2026-12-22T11:00:13Z / 719.7 s
- **Requested by / task or thread:** net-port-forward worker (SHP-N6, SHP-N15 follow-up)
- **Commit / branch / PR:** 8f152d6e1ff1fe593d4b867e1336f2700d5efd72 / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Local replay of the GitHub Actions go job for both Go modules (gofmt, vet, go test -race, build, govulncheck v1.9.0), API docs check, DCO check, the sast job (Bandit 1.9.4, gosec v2.30.0, Semgrep 1.184.0, scripts/sast_gate.py) and the SHP-N15 real-binary port forward check, on the commits that add POST /v1/fleet/dispatch (SHP-N6 read-only slice) and change the port forward client's TLS configuration.

## How it was run

bash /tmp/shpn6/replay.sh in the worktree, Go 1.27.5 (GOTOOLCHAIN), GOFLAGS=-p=2. The C++ and Docker jobs were not replayed: the change is Go and docs only. Scanners were installed in a scratch virtualenv and GOPATH outside the repository, at the versions the workflow pins. Windows was not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 14 (packages); exit code 0; duration 719.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash replay.sh from the repository root (artifacts/replay.sh; it needs artifacts/portfwd_e2e.sh at /tmp/shpn15 and the scanners installed)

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_110013Z_gateway_8f152d6`
