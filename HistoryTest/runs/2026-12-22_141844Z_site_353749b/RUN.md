# 2026-12-22_141844Z_site_353749b — Visual Lab batch 1: 26 specs, shared site rules and site checks

- **Date (UTC) / duration:** 2026-12-22T14:18:44Z / 16.9 s
- **Requested by / task or thread:** project thread: Update all project sites and visual labs
- **Commit / branch / PR:** 353749b24f67c50eda8f45054ab3c9b2d9ddcd07 / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The lab rules and checker, the lab page-file writer, the cross-site and private-name rules and the site-live script (38 tests), the lab checker over the 26 labs that have a spec, the site page and link check, the cross-site link check, the docs bundle tests and the roadmap census check.

## How it was run

node --test on all test files in site/tools, then check-labs.mjs, check.mjs, check-ecosystem.mjs --site p2p, scripts/test_build_docs_bundle.py and scripts/universal_roadmap_inventory.py --check. A separate look in Chromium at 1440x900 and at iPhone 13 size opened every lab with a spec, stepped through all cases and both views: 52 lab and size pairs. Two pairs timed out while loading on the first pass and passed when run again; the four labs changed after that pass were run again, 8 of 8 clean. The pictures are not in the archive.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 16.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `353749b24f67` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141844Z_site_353749b`
