# 2026-12-13_080426Z_labartex_e1bf9ff — ARTEX full container e2e at e1bf9ff8: overall result and container logs

- **Date (UTC) / duration:** 2026-12-13T08:04:26Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** e1bf9ff8c7c063663b08d67e0fceb7b0d07ed3db / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the full path gateway, lab node, ARTEX runner returns a real report with findings. This folder holds the logs, responses and reports of the four e2e runs recorded just before it.

## How it was run

setup.sh --offline-lab, then the offline-lab-artex profile only, engines native,artex, static mode, wall 1200 s, HTTPS with the stack's CA. Three runs used the branch unchanged; the fourth added bridge-trim.patch. No guard was disabled and the unisolated flag was never set.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The container path works on the unmodified branch: runner healthy, ARTEX started, self-test, canaries and attestation passed in every run, and the report came back before the time limit. Every report is incomplete with 0 findings and 0 files scanned.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 the bridge rejects conversations over 64 messages before trimming them. 2 its trimming drops ARTEX's system prompt and the task. 3 the small local models stall or loop in ARTEX's planner. 4 the e2e script calls a run partial although nothing was assessed, so --allow-incomplete would pass it.

## Verdict: fail

No run produced a finding, so the gate for PR 720 is not met.

## How to reproduce

Check out commit `e1bf9ff8c7c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-1200-gateway.log`: log of the run
- `logs/artex-e2e-1200-node-lab.log`: log of the run
- `logs/artex-e2e-1200-report.zip`: log of the run
- `logs/artex-e2e-1200-response.json`: log of the run
- `logs/artex-e2e-1200-runner.log`: log of the run
- `logs/artex-e2e-1200b-gateway.log`: log of the run
- `logs/artex-e2e-1200b-node-lab.log`: log of the run
- `logs/artex-e2e-1200b-report.zip`: log of the run
- `logs/artex-e2e-1200b-response.json`: log of the run
- `logs/artex-e2e-1200b-runner.log`: log of the run
- `logs/artex-e2e-14b-gateway.log`: log of the run
- `logs/artex-e2e-14b-node-lab.log`: log of the run
- `logs/artex-e2e-14b-report.zip`: log of the run
- `logs/artex-e2e-14b-response.json`: log of the run
- `logs/artex-e2e-14b-runner.log`: log of the run
- `logs/artex-e2e-trim-gateway.log`: log of the run
- `logs/artex-e2e-trim-node-lab.log`: log of the run
- `logs/artex-e2e-trim-report.zip`: log of the run
- `logs/artex-e2e-trim-response.json`: log of the run
- `logs/artex-e2e-trim-runner.log`: log of the run
- `logs/bridge-trim.patch`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 8 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_080426Z_labartex_e1bf9ff`
