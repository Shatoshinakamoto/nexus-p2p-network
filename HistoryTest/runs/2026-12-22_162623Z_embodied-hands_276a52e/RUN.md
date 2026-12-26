# 2026-12-22_162623Z_embodied-hands_276a52e — ENW-PC-5 recheck without the mouse: long task, gateway restart, stop

- **Date (UTC) / duration:** 2026-12-22T16:26:23Z / not recorded
- **Requested by / task or thread:** PC test pass, archived by the thread Audit and finish all roadmaps
- **Commit / branch / PR:** 276a52e08d7cb8c2b16befffef483d82d63b82e1 / not recorded
- **Area / components under test:** embodied-hands (other test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network 276a52e08. ENW-PC-5 recheck without the mouse: long task, gateway restart, stop

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Practice gateway on loopback, dry run or a helper that only waits. The window was closed by sending the close message, not by a click. The commit named above is the one of this repository; the PC pass named its own folder's commit. The PC pass recorded this run as `2026-12-22_162623Z_embodied-hands_0bc2a85`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

A 120 s task ended done with 12 steps and counted; registered again 2.6 s after a gateway restart; Ctrl-C and closing the window both ended with exit 0. Pause, long pause, budget and cancel cases were not run yet.

passed 3, failed 0, skipped 4.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

What ran is right; the cases with a person at the mouse are still open.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/enw5d-a.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162623Z_embodied-hands_276a52e`
