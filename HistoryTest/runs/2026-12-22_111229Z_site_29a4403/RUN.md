# 2026-12-22_111229Z_site_29a4403 — Site checks after linking the NEXUS sites from one list

- **Date (UTC) / duration:** 2026-12-22T11:12:29Z / 14.6 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 29a440344df40890034a92635e5e7932a9f32271 / claude/project-thread-y2fgpw
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

The built documentation site in site/ after the shared list of NEXUS sites (site/tools/ecosystem.json) replaced the hand-written project lists, the Visual Lab label layout changed, and vercel.json was limited to main and site-preview branches. Checked: internal links and anchors, no inline script or style, the privacy scan, the Content-Security-Policy in vercel.json, and the three cross-site rules (promised pages exist, links only to promised pages of the other sites, repository links only to the public allow-list).

## How it was run

node site/tools/check.mjs, then node site/tools/check-ecosystem.mjs --site p2p, on the committed site. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

check.mjs: 1414 files, 660 pages, 135335 internal links, no problems. check-ecosystem: 0 problems.

passed 2, failed 0, skipped 0; exit code 0; duration 14.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site p2p

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_111229Z_site_29a4403`
