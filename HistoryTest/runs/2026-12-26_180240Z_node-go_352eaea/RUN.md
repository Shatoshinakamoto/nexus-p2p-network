# 2026-12-26_180240Z_node-go_352eaea — Windows builds under Wine: shared tables, forms, canvas

- **Date (UTC) / duration:** 2026-12-26T18:02:40Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 352eaea17c795848f129b7d615c61d9cfb34e101 / claude/project-thread-teq3go,PR815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Windows builds of seven packages, because a real Windows computer was not at hand.

## How it was run

Windows test programs built on Linux and started with Wine 9, one package after the other

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

139 top-level tests passed, 2 failed: TestPublishStopsOnSecretsAndLinks and TestReadSecret. Both fail only under Wine, as in the batches before.

passed 139, failed 2, skipped not counted.

## Failures and analysis

TestPublishStopsOnSecretsAndLinks, TestReadSecret (Wine only)

## Verdict: partial

No reason recorded.

## How to reproduce

GOOS=windows go test -c each package, then run it with Wine

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/wine5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180240Z_node-go_352eaea`
