# 2026-12-26_132147Z_site_5ab818c — Documentation site: every page opened in a real browser, page checks, site tools

- **Date (UTC) / duration:** 2026-12-26T13:21:47Z / 230.7 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 5ab818c4b51809a61e7e365d60cb034386fdb8eb / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All pages at desktop and phone size after 55 guides, tutorials and example pages were written from the code, the unit tests of the site tools with the new reader for option names, the link check, the page check, the Visual Lab check and the links to the other sites.

## How it was run

node --test on the site tools, check.mjs, check-pages.mjs, check-labs.mjs and check-ecosystem.mjs on the committed pages, then browse.mjs: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 64, failed 0, skipped 0 (packages); exit code 1; duration 230.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `5ab818c4b518` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132147Z_site_5ab818c`
