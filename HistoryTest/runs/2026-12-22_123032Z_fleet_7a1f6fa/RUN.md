# 2026-12-22_123032Z_fleet_7a1f6fa — SHP-N1 node keeper: first full replay on the uncommitted tree, one new test wrong

- **Date (UTC) / duration:** 2026-12-22T12:30:32Z / not recorded
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** 7a1f6fa22 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

First full replay of the CI go job, SAST job and real-binary check for the SHP-N1 node keeper, run on the working tree before it was committed (base commit 7a1f6fa plus the uncommitted keeper change).

## How it was run

bash /tmp/shpn1k/replay.sh in the worktree, Go 1.27.5, GOFLAGS=-p=2; output saved by hand and added here afterwards (the recorder did not run it).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Node module: internal/fleet TestKeeperForkRule failed; every other package passed. Gateway module: all passed. govulncheck: no vulnerabilities. API docs 548 routes, 0 missing. SAST gate: 0 new findings. Real-binary check: E2E-OK.

passed not counted, failed 1, skipped not counted.

## Failures and analysis

TestKeeperForkRule (a test written for this change) expected a fixed head, but its two branches had the same depth, so rule 2 of the library (smaller tip hash wins) picked either one from run to run. The test was wrong, the code was not: the test now makes one branch longer. Fixed before the commit; see 2026-12-22_120832Z_fleet_995160a and 2026-12-22_122608Z_fleet_995160a for the committed tree.

## Verdict: fail

No reason recorded.

## How to reproduce

Not reproducible as is: the tree was not committed. The corrected test is in commit 995160a.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/trial-failed.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_123032Z_fleet_7a1f6fa`
