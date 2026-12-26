# 2026-12-22_162620Z_reach-tcp-punch_276a52e — internal/reach tests on Windows, recheck

- **Date (UTC) / duration:** 2026-12-22T16:26:20Z / not recorded
- **Requested by / task or thread:** PC test pass, archived by the thread Audit and finish all roadmaps
- **Commit / branch / PR:** 276a52e08d7cb8c2b16befffef483d82d63b82e1 / not recorded
- **Area / components under test:** reach-tcp-punch (other test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network 276a52e08. internal/reach tests on Windows, recheck

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. go test ./internal/reach. The commit named above is the one of this repository; the PC pass named its own folder's commit. The PC pass recorded this run as `2026-12-22_162620Z_reach-tcp-punch_0bc2a85`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

TestPunchTCPMappedCandidate passes; TestPortForwardAdminSocket and TestPythonDialerInterop skip.

passed 90, failed 0, skipped 2.

## Failures and analysis

None.

## Verdict: pass

The port-block failure is gone.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/reach-recheck.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162620Z_reach-tcp-punch_276a52e`
