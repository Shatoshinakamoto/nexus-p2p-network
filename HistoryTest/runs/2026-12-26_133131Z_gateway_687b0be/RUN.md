# 2026-12-26_133131Z_gateway_687b0be — The test of the queue log no longer depends on how busy the computer is (pull request 773)

- **Date (UTC) / duration:** 2026-12-26T13:31:31Z / 129.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 687b0bec1 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

TestBenchLogPagesKeepTheirNumbersDuringCompactions reads pages of the queue log while the file is compacted. In GitHub run 51949738463 it failed with 'nothing was tested: 40 compactions, 0 pages': the compactions got the lock every time. Before the repair 1 of 18 starts failed here in the same way.

## How it was run

The four TestBenchLog tests, built with the race detector, 15 times each with 1, 2 and 4 processors (-test.cpu).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

180 of 180 passed, no data race. Each start of the repaired test read between 87 and 373 pages in a trial before this run; before the repair 0 to 75.

passed 180, failed 0, skipped 0; duration 129.0 s.

## Failures and analysis

With the old behaviour put back (the file is opened after the lock is given back) TestBenchLogPageOpensTheFileUnderTheLock fails every time. The repaired test does not notice that fault by itself: it looks at the numbers under load, with the race detector.

## Verdict: pass

No reason recorded.

## How to reproduce

cd P2P-AI-Gateways/Go/internal/gateway && go test -race -run TestBenchLog -count 15 -cpu 1,2,4 .

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/benchlog.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133131Z_gateway_687b0be`
