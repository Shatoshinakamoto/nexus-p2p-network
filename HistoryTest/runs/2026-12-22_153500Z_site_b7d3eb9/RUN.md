# 2026-12-22_153500Z_site_b7d3eb9 — Documentation site: every diagram draws and keeps its signs

- **Date (UTC) / duration:** 2026-12-22T15:35:00Z / 67.0 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** b7d3eb9e25af595ffc73cbae15532a819f4457bd / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

41 Mermaid diagrams that were shown as raw source text now draw, and 33 drawings whose labels had lost a < or > sign were drawn again. The site tests, the site checks, and every page with a changed drawing opened in Chromium at desktop and phone size.

## How it was run

Node.js test runner, site/tools/check.mjs, check-ecosystem.mjs, check-labs.mjs, then a page sweep that records console errors, sideways scrolling, missing images and raw diagram text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (packages); exit code 0; duration 67.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-p2pdiag.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153500Z_site_b7d3eb9`
