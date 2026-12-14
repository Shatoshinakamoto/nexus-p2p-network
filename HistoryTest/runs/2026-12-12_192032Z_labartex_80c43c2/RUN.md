# 2026-12-12_192032Z_labartex_80c43c2 — DIAGNOSTIC mode A with PostgreSQL socket folder tightened to 0700, qwen2.5:3b

- **Date (UTC) / duration:** 2026-12-12T19:20:32Z / 26.0 s
- **Requested by / task or thread:** ADR-063 increment 3 PC validation
- **Commit / branch / PR:** 80c43c2a76b1ca9ce35ce2dd44a4e3f6ce668850 / 720
- **Area / components under test:** labartex (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Mode A of image p2p-lab-artex:inc3: p2plab entry run directly (no gateway, node or p2psandbox canaries): PostgreSQL, bridge, ARTEX self-test, login, task, report.

## How it was run

Lab container as compose.lab.yml offline-lab-artex: network none, read-only, 0:0 in rootless userns, no-new-privileges, cap-drop ALL + SETUID SETGID CHOWN DAC_OVERRIDE FOWNER SETPCAP KILL, 4 GB, 2 CPU. Static mode on a small sample app. Stand-in broker in a second container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80c43c2a76b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/main.go`: other evidence
- `artifacts/smoke_a.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192032Z_labartex_80c43c2`
