# 2026-12-22_073031Z_hub_b8d349b — CSH-14 hub package mirrors

- **Date (UTC) / duration:** 2026-12-22T07:30:31Z / 59.2 s
- **Requested by / task or thread:** community sharing hub thread
- **Commit / branch / PR:** b8d349b0af5b029532b152eaa80f5805ce56f84a / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

Admin CAR upload to the community hub, verification, serving, restart, removal and refusals; sharestore WriteCAR; API docs coverage.

## How it was run

go test -race on the hub tests of P2P-AI-Gateways/Go and on sharestore/sharepkg of P2P-AI-Nodes/Go, then check_api_docs.py. The full go test -race ./... of the gateway module passed (exit 0, 22 packages) before the commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 167, failed 0, skipped 2 (tests); exit code 0; duration 59.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the commands in how from the repository root at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073031Z_hub_b8d349b`
