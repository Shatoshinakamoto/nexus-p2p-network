# 2027-01-02_122117Z_site_d47589b — Whole P2P site, built at publish time, on main of 2027-01-02

- **Date (UTC) / duration:** 2027-01-02T12:21:17Z / 208.1 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** d47589b7a33583ac06d880cef36b9a3a3677a9fb / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool tests, links, page rules, labs, links to the other sites, and every page in Chromium at desktop and phone size. A Vercel preview of the same commit built and served a reference page; the builder folder answered not found.

## How it was run

Built site served locally with its production headers; Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 69, failed 0, skipped 0 (packages); exit code 0; duration 208.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d47589b7a335` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122117Z_site_d47589b`
