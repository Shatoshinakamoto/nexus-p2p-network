# 2026-12-26_135338Z_desktop_bec0678 — Desktop pages: type check, unit tests, both builds and the page package smoke test

- **Date (UTC) / duration:** 2026-12-26T13:53:38Z / 4.6 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

PRC-F-16a: the pages run with a host that is not Tauri. package-smoke mounts the built package in Chromium with a fake host.

## How it was run

npm run check, npm test, npm run build, npm run build:package, npm run package-smoke

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 79, failed 0, skipped 0 (packages); exit code 0; duration 4.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Desktop/app && npm ci && npm run check && npm test && npm run build && npm run build:package && npm run package-smoke

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135338Z_desktop_bec0678`
