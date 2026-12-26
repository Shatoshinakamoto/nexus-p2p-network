# 2026-12-26_132601Z_site_5ab818c — Documentation site: guides, tutorials, examples and API pages in a real browser

- **Date (UTC) / duration:** 2026-12-26T13:26:01Z / 46.8 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 5ab818c4b51809a61e7e365d60cb034386fdb8eb / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The pages that were written from the code, at desktop and phone size, the unit tests of the site tools, the link check, the page check and the links to the other sites.

## How it was run

node --test on the site tools, check.mjs, check-pages.mjs and check-ecosystem.mjs, then browse.mjs with --only for these pages: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 64, failed 0, skipped 0 (packages); exit code 0; duration 46.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5ab818c4b518` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132601Z_site_5ab818c`
