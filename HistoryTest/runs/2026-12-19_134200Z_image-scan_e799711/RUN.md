# 2026-12-19_134200Z_image-scan_e799711 — trivy HIGH/CRITICAL scan of gateway, node and web images after the image fixes

- **Date (UTC) / duration:** 2026-12-19T13:42:00Z / not recorded
- **Requested by / task or thread:** thread-sync-repos-fix-ci
- **Commit / branch / PR:** e7997112 / not recorded
- **Area / components under test:** image-scan (scan test)
- **Machine:** cloud container

## What was tested and why

CI container job failed on fixable HIGH findings; this checks the refreshed digests, apk upgrade and pip removal.

## How it was run

Images built through the proxy with the container CA injected into a temporary Dockerfile copy only; trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed. Node/web were scanned with the e7997112 changes in the working tree minutes before that commit. node:python and runtime-tests images could not be built here (apt over plain HTTP and github archive downloads refused by the proxy).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gateway 0, node 0, web 0 fixable HIGH/CRITICAL findings.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

node:python and runtime-tests not built in the cloud (proxy limits); left for the PC pass.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `e7997112` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/trivy-gateway.txt`: log of the run
- `logs/trivy-node.txt`: log of the run
- `logs/trivy-web.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_134200Z_image-scan_e799711`
