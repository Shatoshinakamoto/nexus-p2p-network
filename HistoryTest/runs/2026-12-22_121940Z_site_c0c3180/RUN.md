# 2026-12-22_121940Z_site_c0c3180 — site-live workflow script tests and site checks

- **Date (UTC) / duration:** 2026-12-22T12:19:40Z / 23.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c0c31806bd6326897578759166c71afe89660e26 / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The shell step of .github/workflows/site-live.yml (8 cases against a stand-in for gh), the site page and link check, the cross-site link check, the docs bundle tests and the roadmap census check.

## How it was run

node --test site/tools/site-live.test.mjs, then site/tools/check.mjs, check-ecosystem.mjs --site p2p, scripts/test_build_docs_bundle.py and scripts/universal_roadmap_inventory.py --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 23.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out the commit and run the command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121940Z_site_c0c3180`
