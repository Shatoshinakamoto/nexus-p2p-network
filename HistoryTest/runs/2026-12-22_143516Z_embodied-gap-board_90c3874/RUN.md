# 2026-12-22_143516Z_embodied-gap-board_90c3874 — ENW-29 gap board, ENW-36 one key is one voice, ENW-30 accessibility reports without reachability

- **Date (UTC) / duration:** 2026-12-22T14:35:16Z / 126.3 s
- **Requested by / task or thread:** embodied network thread (ENW-29, ENW-30, ENW-36)
- **Commit / branch / PR:** 90c3874cd1e29693aa5983bcbf59f8143e3c47d4 / not recorded
- **Area / components under test:** embodied-gap-board (integration test)
- **Machine:** cloud container

## What was tested and why

ENW-29: the commons reads which intents a pack's signed skills carry, takes replay reports about one intent and lists which published 'cannot do yet' gaps are closed by which pack. ENW-36: a key is one voice in a pack's score however many version labels it names (before: 32 labels lifted a score from 0.21 to 0.89). ENW-30: an accessibility report may leave out the reachability count, and the reachability median needs k reporters of its own. Also the two tests that failed on a busy machine and the new script that runs a package in parts. Follows the failed run 2026-12-22_141902Z_embodied-gap-board_822e195.

## How it was run

Whole gateway package in four processes (scripts/go_test_parts.py), then the commons, gap, consensus, federation, hub bridge, NXDB vector, inject relay and relay trace tests with the race detector, then the node packages embodiedpack, embodiedscope and embodiedhands with the race detector, then the script's own tests. The intent vector pack was written by nexus-database (b5f1cb8).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 126.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/go_test_parts.py; python3 scripts/go_test_parts.py --race --parts 2 --run 'Commons|Gap|A11y|Intent|Consensus|NXDB|Federat|HubBridge|InjectRelay|RelayTrace'; (cd P2P-AI-Nodes/Go && go test -race -count=1 ./embodiedpack ./embodiedscope ./embodiedhands); python3 -I scripts/test_go_test_parts.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143516Z_embodied-gap-board_90c3874`
