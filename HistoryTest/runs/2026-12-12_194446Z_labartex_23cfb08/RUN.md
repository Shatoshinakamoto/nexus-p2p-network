# 2026-12-12_194446Z_labartex_23cfb08 — Mode A, increment 4 plus password file fix, qwen2.5-coder:7b

- **Date (UTC) / duration:** 2026-12-12T19:44:46Z / 427.0 s
- **Requested by / task or thread:** ADR-063 increment 4 PC validation
- **Commit / branch / PR:** 23cfb08bc13d64ffc67920edd9ed3443cfd5bea8 / 720
- **Area / components under test:** labartex (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Mode A of image p2p-lab-artex:inc4fix: p2plab entry run directly (no gateway, node or p2psandbox canaries): PostgreSQL, bridge, ARTEX self-test, login, task, report.

## How it was run

Lab container as compose.lab.yml offline-lab-artex: network none, read-only, 0:0 in rootless userns, no-new-privileges, cap-drop ALL + SETUID SETGID CHOWN DAC_OVERRIDE FOWNER SETPCAP KILL, 4 GB, 2 CPU. Static mode on a small sample app. Stand-in broker in a second container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 427.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `23cfb08bc13d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/main.go`: other evidence
- `artifacts/smoke_inc4.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194446Z_labartex_23cfb08`
