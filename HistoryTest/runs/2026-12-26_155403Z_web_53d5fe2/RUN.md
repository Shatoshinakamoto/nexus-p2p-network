# 2026-12-26_155403Z_web_53d5fe2 — Web app and desktop view: lint, types, tests, production build

- **Date (UTC) / duration:** 2026-12-26T15:54:03Z / 42.1 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 53d5fe2c4b9feb040e8dd894a19a1a50aa45e0ea / not recorded
- **Area / components under test:** web (unit test)
- **Machine:** cloud container

## What was tested and why

The two TypeScript copies of the licence table changed (Llama 3.3 and 4); this is what the CI jobs web and desktop (view) run.

## How it was run

Node 22 (CI uses 26 for the web app), both apps side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 77, failed 0, skipped 0 (packages); exit code 0; duration 42.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `53d5fe2c4b9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_155403Z_web_53d5fe2`
