# 2026-12-12_125015Z_codexbox-linux_0aac111 — Installed Codex CLI 0.177.3 as the codex-linux stage, non-root e2e

- **Date (UTC) / duration:** 2026-12-12T12:50:15Z / 1.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0aac11108d39f22639c5596013b13323c72adc2f / not recorded
- **Area / components under test:** codexbox-linux (e2e test)
- **Machine:** cloud container

## What was tested and why

probe 9/9 through the installed stage, confined exec, fall-back to the pinned stage for bundled bwrap / untested version / group-writable CLI, owner options only in front

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0aac11108d39` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125015Z_codexbox-linux_0aac111`
