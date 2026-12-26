# 2026-12-26_143528Z_site_b95c441 — Public site: site map, page heads and all pages in a browser

- **Date (UTC) / duration:** 2026-12-26T14:35:28Z / 615.4 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** b95c441ef255f681f1eff793db8ac01ff0d2ee31 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The tool tests, the link check, the page check, the lab check and every page in a real browser at desktop and phone size, after the site map and the page heads were repaired. An earlier start of this run was cut off by a restart of the cloud computer before it had a result.

## How it was run

The commands in command.txt, started from the repository folder. The two browser runs run at the same time.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 68, failed 0, skipped 0 (packages); exit code 0; duration 615.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b95c441ef255` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143528Z_site_b95c441`
