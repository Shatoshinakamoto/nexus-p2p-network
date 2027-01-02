# 2026-12-26_161428Z_node-go_ff2c40f — Windows builds under Wine: shared pages, limits file, p2pshard, p2pegress

- **Date (UTC) / duration:** 2026-12-26T16:14:28Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff2c40fb817ac7faec199590865e842de521b084 / claude/project-thread-teq3go, PR 815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Windows builds of seven packages, because a real Windows computer was not at hand.

## How it was run

GOOS=windows go test -c, then the test programs under Wine 9.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All tests of shareddoc, lendlimits, egress, p2phost and p2pegress pass; one test each fails in peerhost and shard.

passed 125, failed 2, skipped not counted.

## Failures and analysis

TestPublishStopsOnSecretsAndLinks and TestReadSecret. Both are older tests of code that this change does not touch, and both depend on links or file rights, which Wine does not treat like Windows. The Windows job of the CI runs them on real Windows.

## Verdict: partial

No reason recorded.

## How to reproduce

Build with GOOS=windows go test -c and run the .exe on Windows or under Wine.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/wine4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161428Z_node-go_ff2c40f`
