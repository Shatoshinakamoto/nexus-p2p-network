# 2026-12-26_141417Z_site_12ac6df — Public site: all 64 Visual Labs, page checks and a browser check of every lab

- **Date (UTC) / duration:** 2026-12-26T14:14:17Z / 124.0 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 12ac6dfef99250d649fb0171a5b8e42833062a55 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Every Visual Lab of the public site has a spec that follows the code. Checked: the tests of the site tools, all pages and links, all lab specs with their worked examples, links to the other sites, and every lab page in a real browser at desktop and phone size with every slider at both ends.

## How it was run

Node.js tests and checkers of site/tools, then browse.mjs (Chromium) on the lab pages and the home page, one process for each size.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 66, failed 0, skipped 0 (packages); exit code 0; duration 124.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `12ac6dfef992` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141417Z_site_12ac6df`
