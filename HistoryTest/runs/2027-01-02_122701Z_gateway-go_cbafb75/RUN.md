# 2027-01-02_122701Z_gateway-go_cbafb75 — Gateway: vet, build, all tests with race detection after the merge with #884 and the p2preach fix

- **Date (UTC) / duration:** 2027-01-02T12:27:01Z / 322.6 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** cbafb75a5bb65062fc801258b4e2b95dff41a212 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** gateway-go (unit test)
- **Machine:** cloud container

## What was tested and why

Items in need of keepers, collections, packs without votes, with main; the order test no longer depends on a random address.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 122, failed 0, skipped 5 (packages); exit code 0; duration 322.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122701Z_gateway-go_cbafb75`
