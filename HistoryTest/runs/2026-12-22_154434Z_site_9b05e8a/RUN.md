# 2026-12-22_154434Z_site_9b05e8a — Documentation site: every diagram draws and keeps its signs

- **Date (UTC) / duration:** 2026-12-22T15:44:34Z / 70.3 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 9b05e8a9e5f3583187ecedd5122fec7d3b4077f4 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

41 Mermaid diagrams that were shown as raw source text now draw, 33 drawings whose labels had lost a < or > sign were drawn again, and long names and formulas stay inside a phone screen. The site tests, the site checks, and every page with a changed drawing or an earlier finding opened in Chromium at desktop and phone size. A sweep of all 664 pages before this run found the pages that were too wide.

## How it was run

Node.js test runner, site/tools/check.mjs, check-ecosystem.mjs, check-labs.mjs, then a page sweep that records console errors, sideways scrolling, missing images and raw diagram text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (packages); exit code 0; duration 70.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_154434Z_site_9b05e8a`
