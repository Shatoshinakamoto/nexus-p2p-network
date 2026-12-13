# 2026-12-13_122511Z_labartex-native-tools_66cd4eb — ARTEX offline-lab native tool-calling (opt-in, off by default)

- **Date (UTC) / duration:** 2026-12-13T12:25:11Z / 0.5 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 66cd4ebb3bdff263c5047d6bc113f8105ef22fb1 (plus uncommitted changes) / 720
- **Area / components under test:** labartex-native-tools (unit test)
- **Machine:** cloud container

## What was tested and why

New opt-in native tool-calling path through the chat-only lab broker and the in-container labartex bridge, so a tool-calling agent model can drive ARTEX. Off by default; bounded; broker never executes a tool. Verifies broker/bridge/config/runner wiring and that the chat-only guard is unchanged when off.

## How it was run

go test on internal/node, internal/labartex, internal/sandbox, internal/lab in P2P-AI-Nodes/Go; go vet ./... and cross-build linux/windows/darwin verified separately (logs attached); bash -n on node-native-entrypoint.sh and YAML load of compose.lab.yml passed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test ./internal/node ./internal/labartex ./internal/sandbox ./internal/lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/go-vet.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_122511Z_labartex-native-tools_66cd4eb`
