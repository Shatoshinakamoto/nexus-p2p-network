# 2026-12-12_192807Z_lab-toolbox-scan_b0ab465 — Toolbox additions: Dockerfile pins, REA lock install + npm audit, licence review (npm), cross-OS builds

- **Date (UTC) / duration:** 2026-12-12T19:28:07Z / 24.2 s
- **Requested by / task or thread:** tool-integrations thread, B5 part 2
- **Commit / branch / PR:** b0ab46546fd9d81067b8b996d1fad835b487e553 (plus uncommitted changes) / PR 725
- **Area / components under test:** lab-toolbox-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Supply-chain and build checks for the B5 part 2 toolbox additions: check-dockerfile-pins on the toolbox Dockerfile (hadolint image by index digest, node image by digest, npm ci, whatweb from the apt snapshot); a clean npm ci --ignore-scripts --omit=dev --omit=optional of deploy/lab/rea (the image's exact install) with npm audit and rea --version; the licence review of every npm lockfile including the new sandbox-lab-rea component (optional packages skipped for it); go vet and builds of the nodes and gateway modules for linux, windows and darwin.

## How it was run

Cloud container, Node 22.23.5 (npm from it), Go 1.27.4. The npm install uses the public registry through the container's proxy; npm audit queries the registry's advisory endpoint. The licence review writes to a temporary file, not the repo doc.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 24.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

sh scripts in command.txt from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192807Z_lab-toolbox-scan_b0ab465`
