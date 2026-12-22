# 2026-12-22_114628Z_site_96195fb — Site checks after merging main into the site branch

- **Date (UTC) / duration:** 2026-12-22T11:46:28Z / 17.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 96195fb2ff9c0a899277100b24417b33bb813ba3 / PR-760
- **Area / components under test:** site (integration test)
- **Machine:** cloud container

## What was tested and why

The site's own checks (links, CSP rules, links to the other NEXUS sites) and the docs bundle check, after main was merged into the site branch and the site was rebuilt.

## How it was run

Cloud container, branch claude/project-thread-y2fgpw. One shell command chain; each tool exits non-zero on a problem.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 2; duration 17.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 2.

## How to reproduce

Run the command in command.txt from the repository root after node site/tools/build.mjs.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114628Z_site_96195fb`
