# 2026-12-26_194742Z_desktop_7b7dfcc — Desktop file tool for AI apps: core, page, real program

- **Date (UTC) / duration:** 2026-12-26T19:47:42Z / 107.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b7dfcc088a13bd0ce9dae37b8b145c17c1c9b1e (plus uncommitted changes) / not recorded
- **Area / components under test:** desktop (other test)
- **Machine:** cloud container

## What was tested and why

The new file tool for AI apps (files_mcp.rs), its page and its command (rows P2P-NEXT-FS-01 and FS-04).

## How it was run

Linux cloud container, all in one script; the session starts the built program with a read-only folder.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

235 Rust tests, 79 interface tests, 84 browser checks passed; 13 live Rust tests are ignored by default. Session: the file in the folder was read, a file outside and a write were refused (3 checks).

passed 401, failed 0, skipped 13; duration 107.0 s.

## Failures and analysis

none

## Verdict: pass

every command ended with 0

## How to reproduce

run the listed commands in P2P-AI-Desktop

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desk.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_194742Z_desktop_7b7dfcc`
