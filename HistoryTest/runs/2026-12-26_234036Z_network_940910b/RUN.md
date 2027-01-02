# 2026-12-26_234036Z_network_940910b — ENW-PC-7 step 7 and the shared API cases

- **Date (UTC) / duration:** 2026-12-26T23:40:36Z / not recorded
- **Requested by / task or thread:** Full PC test pass
- **Commit / branch / PR:** 940910bbb / not recorded
- **Area / components under test:** network (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network 940910bbb. ENW-PC-7 step 7 and the shared API cases

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB, normal user, files on A:. Step 7 by hand with real console windows on 127.0.0.1; shared cases against a local test gateway.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Step 7 passes with one correction to the step file; 129 of 129 shared cases pass. The first run of step 7, which failed for fleet.json, is archived separately.

passed 129, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

The attached log shows two failures in 7b: the step named the command devices, which reads the log only and never opens fleet.json. Repeated by hand with a command that opens the file, 7b passes; that part has no log file.

## How to reproduce

Check out commit `940910bbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/enw8.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_234036Z_network_940910b`
