# 2026-12-26_150205Z_gateway_1bfe773 — Policy file guard, package updates and test recorder: checks before the pull request

- **Date (UTC) / duration:** 2026-12-26T15:02:05Z / not recorded
- **Requested by / task or thread:** thread Audit and finish all roadmaps
- **Commit / branch / PR:** 1bfe773fa9cee8100845903d28d0978c338cd5f1 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The gateway module, the scripts' own tests and the code security scan, after the policy file guard was added. The numbers count Go packages and script test files, not single tests.

## How it was run

go test ./... in P2P-AI-Gateways/Go ran on the tree before the guard was bound to the state folder with os.Root; go test ./internal/gateway ran again after that change, the only Go change in between. The scan and gate steps of the CI job sast ran with their own text; after the change the three gosec reports of the gateway were made again and the gate ran again.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

28 Go packages with tests pass. 30, 25 and 4 script tests pass. The first scan named two new findings (gosec G703) in checkPersistTarget; they are gone with os.Root, 228 known findings are in the baseline and none is new.

passed 31, failed 0, skipped 0.

## Failures and analysis

None in the final state. The first scan failed as described.

## Verdict: pass

Every check ended without a failure

## How to reproduce

Check out commit `1bfe773fa9ce` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net2-gw.log`: log of the run
- `logs/net2-gw2.log`: log of the run
- `logs/net2-scripts.log`: log of the run
- `logs/sast-gate-final.txt`: log of the run
- `logs/sast-net2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150205Z_gateway_1bfe773`
