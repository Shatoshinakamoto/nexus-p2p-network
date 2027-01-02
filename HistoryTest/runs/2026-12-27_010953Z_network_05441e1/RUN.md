# 2026-12-27_010953Z_network_05441e1 — PR 841: bench kit and provider tests on Windows, second repair

- **Date (UTC) / duration:** 2026-12-27T01:09:53Z / not recorded
- **Requested by / task or thread:** Full PC test pass
- **Commit / branch / PR:** 05441e1c4 / not recorded
- **Area / components under test:** network (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network 05441e1c4. PR 841: bench kit and provider tests on Windows, second repair

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB, normal user, files on A:. go test ./internal/benchprov ./cmd/p2pbench ./sharepkg three times; scripts/test_bench_kit.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

127 pass and 3 skipped in each run; the kit test runs 15, all pass. The attached log is of the run BEFORE this repair (1 failure, 3 skipped); the output of the passing runs was not kept as a file.

passed 127, failed 0, skipped 3.

## Failures and analysis

None recorded.

## Verdict: pass

The three skips are expected.

## How to reproduce

Check out commit `05441e1c4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/p841.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_010953Z_network_05441e1`
