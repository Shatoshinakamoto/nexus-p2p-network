# 2026-12-12_160220Z_labreplica-e2e_5ca5db5 — Real browser records a live app; the replica serves it with no network

- **Date (UTC) / duration:** 2026-12-12T16:02:20Z / 2.4 s
- **Requested by / task or thread:** tool-integrations thread, build batch B5 part 1
- **Commit / branch / PR:** 5ca5db5fdfb1e6c0bd41dcb0ea4cc01a2817b54f / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** labreplica-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/lab_replica_e2e.py: Chromium records a local test app (CSP, HttpOnly session cookie with a random value, a script that fetches JSON) into a HAR; the app is stopped; inside unshare -rn with only lo up, p2plab replica serves the HAR and Chromium renders the same page; checks title, list, CSP, cookie REDACTED, 404 for unknown paths, no outside route, cookie value absent everywhere, summary endpoints.

## How it was run

python3 -I scripts/lab_replica_e2e.py on the cloud container (pre-installed Playwright Chromium, util-linux unshare, Go builds p2plab from this commit).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (packages); exit code 0; duration 2.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/lab_replica_e2e.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_160220Z_labreplica-e2e_5ca5db5`
