# 2026-12-26_135844Z_gateway_2b10267 — Gateway: the packages that failed in the full run, after the fixes

- **Date (UTC) / duration:** 2026-12-26T13:58:44Z / 78.4 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** 2b102670bf422da02a17627f48f468685cdd6250 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

TestConfigSchemaMatchesConfig (setting type name) and the confined tool process (threads of a cgo build). Every other package passed in the full run before it.

## How it was run

go test -race on internal/toolexec and the config, executor and compose tests of internal/gateway

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 128, failed 0, skipped 0 (tests); exit code 0; duration 78.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./internal/toolexec && go test -race ./internal/gateway -run 'Config|Executor|Compose|AdminUI'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135844Z_gateway_2b10267`
