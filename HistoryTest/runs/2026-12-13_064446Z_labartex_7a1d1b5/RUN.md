# 2026-12-13_064446Z_labartex_7a1d1b5 — ARTEX full container e2e at 7a1d1b5b: overall result and container logs

- **Date (UTC) / duration:** 2026-12-13T06:44:46Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 7a1d1b5bec87ffa0817694ce812a164da7df7c8e / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the unmodified branch runs an ARTEX lab through gateway, lab node and lab runner. This folder holds the container logs, responses, reports and local patches of the three e2e runs recorded just before it.

## How it was run

setup.sh --offline-lab, then the offline-lab-artex profile only, engines native,artex, static mode, HTTPS with the stack's CA. Run 1 used the branch unchanged; run 2 added the sticky-bit fix; run 3 also sent the wall budget. No guard was disabled and the unisolated flag was never set.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unmodified branch: the stack starts, the runner serves as remapped container root, canaries and attestation pass, but ARTEX does not start. With both local fixes the whole path works and returns an incomplete report with 0 findings.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 sticky bit lost in p2plab-artex, ARTEX does not start. 2 the gateway does not pass the wall budget, so a lab that reaches its limit loses the report. 3 ARTEX's agents cannot read the target (folder 0711, file 0600, agent uid 10001). 4 the e2e script passes when the lab status is failed. 5 after a quick runner restart the gateway keeps the old lab key and refuses results. 6 the runner's health check calls python3, which this image does not have, so it shows unhealthy.

## Verdict: fail

ARTEX does not start on the unmodified branch, so the gate for PR 720 is not met.

## How to reproduce

Check out commit `7a1d1b5bec87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gateway-run1-run2.log`: log of the run
- `logs/gateway-run3.log`: log of the run
- `logs/health-and-access-probe.txt`: log of the run
- `logs/lab-runner-run2.log`: log of the run
- `logs/lab-runner-run3.log`: log of the run
- `logs/lab-runner-unchanged.log`: log of the run
- `logs/local-fixes.patch`: log of the run
- `logs/node-lab-run2.log`: log of the run
- `logs/report-run3.zip`: log of the run
- `logs/report.zip`: log of the run
- `logs/response-run3.json`: log of the run
- `logs/response.json`: log of the run
- `logs/sticky-bit.patch`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_064446Z_labartex_7a1d1b5`
