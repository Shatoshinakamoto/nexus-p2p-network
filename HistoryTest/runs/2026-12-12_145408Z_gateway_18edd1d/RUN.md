# 2026-12-12_145408Z_gateway_18edd1d — Go gateway full test suite with the B3 tool-output reducers

- **Date (UTC) / duration:** 2026-12-12T14:54:08Z / 162.8 s
- **Requested by / task or thread:** tool-integrations thread, build batch B3
- **Commit / branch / PR:** 18edd1da5081d535d194af1e8a2617196fc605ce / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

All gateway packages after adding the opt-in tool-output reducers (tool_output_reducers.go, agent-run hook, run counter, config row): checks nothing else changed and the new unit, agent-run and corpus tests pass.

## How it was run

go test ./... -count=1 in P2P-AI-Gateways/Go on the cloud container (Go 1.27.4 linux/amd64); reducers are off by default, the new tests turn them on themselves.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 6 (packages); exit code 0; duration 162.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./... -count=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_145408Z_gateway_18edd1d`
