# 2026-12-12_154643Z_desktop_64761af — Desktop app type check, unit tests, build and ui-smoke with the Usage and Coding agents pages

- **Date (UTC) / duration:** 2026-12-12T15:46:43Z / 93.3 s
- **Requested by / task or thread:** tool-integrations thread, build batch B4
- **Commit / branch / PR:** 64761af9e97696c5ba2b51ecdd91f5659102d998 / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** desktop (integration test)
- **Machine:** cloud container

## What was tested and why

The React app after adding the Usage page (usage.ts heatmap logic, Usage.tsx) and the Coding agents page (CodingAgents.tsx, ipc wrappers, view.ts agentContext/effortLabel): TypeScript check, node --test unit tests, the Vite production build, and the Playwright ui-smoke suite in light and dark with mocked Rust commands (CSP, hostile text, key never shown, confirmations).

## How it was run

bash -c 'npx tsc --noEmit && npm test && npm run build && node tests/ui-smoke.mjs /tmp/uishots-ht' in P2P-AI-Desktop/app on the cloud container with the pre-installed Chromium; node_modules from npm ci --ignore-scripts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0 (packages); exit code 0; duration 93.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Desktop/app && npm ci --ignore-scripts && npx tsc --noEmit && npm test && npm run build && node tests/ui-smoke.mjs <shots-dir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_154643Z_desktop_64761af`
