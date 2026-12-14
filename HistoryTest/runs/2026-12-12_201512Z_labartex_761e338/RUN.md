# 2026-12-12_201512Z_labartex_761e338 — Mode A, unchanged increment 5 image, SCRIPTED finding: is it exported after the time limit

- **Date (UTC) / duration:** 2026-12-12T20:15:12Z / 81.6 s
- **Requested by / task or thread:** ADR-063 increment 5 PC validation
- **Commit / branch / PR:** 761e338debc843e52f2f963d7d6c0b5eab8ffffb / 720
- **Area / components under test:** labartex (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Mode A of image p2p-lab-artex:inc5: p2plab entry run directly (no gateway, node or p2psandbox canaries): PostgreSQL, bridge, ARTEX self-test, login, task, report.

## How it was run

Lab container as compose.lab.yml offline-lab-artex: network none, read-only, 0:0 in rootless userns, no-new-privileges, cap-drop ALL + SETUID SETGID CHOWN DAC_OVERRIDE FOWNER SETPCAP KILL, 4 GB, 2 CPU. Mode static on a small sample app. Stand-in broker in a second container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 81.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `761e338debc8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/main.go`: other evidence
- `artifacts/script_find.json`: other evidence
- `artifacts/smoke_inc5.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_201512Z_labartex_761e338`
