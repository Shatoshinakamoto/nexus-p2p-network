# 2026-12-26_201445Z_gateway_a195a9d — The second fault branch with main 52c2b70c3

- **Date (UTC) / duration:** 2026-12-26T20:14:45Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** a195a9db1 / PR 829
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Main got pull request 832; the merged tree was tested again.

## How it was run

Gateway suites with -race, desktop core, script job, SAST gate locally.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every test counted once: gateway 2145 and 486, desktop core 235. The repaired test was run 100 times more, with 4 processes side by side.

passed 2866, failed 0, skipped 20.

## Failures and analysis

TestSharedNodeSessionsForwardedCallsAreChecked failed once in the full run: it measured the length of the whole answer stream, and the last record of the node's own attach came late. The rejected calls return before anything is written. The test now counts the records of its own calls.

## Verdict: pass

All pass after the repair of the test; the product code of that part is unchanged. No Windows run for this tree yet.

## How to reproduce

go test -race ./... in P2P-AI-Gateways/Go

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast2.log`: log of the run
- `logs/scripts2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum2.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201445Z_gateway_a195a9d`
