# 2026-12-13_083903Z_labartex_f2b96ed — ARTEX full container e2e at f2b96ed1: overall result, logs and planner transcript

- **Date (UTC) / duration:** 2026-12-13T08:39:03Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** f2b96ed1ff75c1586fd68cb558d2b39a81933307 / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether keeping the task text in the bridge lets the 7B model review the code and record findings.

## How it was run

Branch unchanged; lab image rebuilt, gateway and node images from e1bf9ff8 (their code did not change). offline-lab-artex profile only, static mode. One 1200 s run, then two 300 s runs to capture the planner transcript. A watcher read the target file's last-read time and the transcript from outside; it changed nothing in the job.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The container path works: runner healthy, ARTEX started, canaries and attestation passed, reports returned. 0 findings. The target was not read in any of the three runs.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

The planner model repeats one invalid call and never hands out work. Reporting gap: files_scanned is always 0 for ARTEX.

## Verdict: fail

No finding, so the gate for PR 720 as written is not met. The cause seen here is the model, not the container path.

## How to reproduce

Check out commit `f2b96ed1ff75` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e4-gateway.log`: log of the run
- `logs/artex-e2e4-node-lab.log`: log of the run
- `logs/artex-e2e4-report.zip`: log of the run
- `logs/artex-e2e4-response.json`: log of the run
- `logs/artex-e2e4-runner.log`: log of the run
- `logs/artex-e2e4-short-gateway.log`: log of the run
- `logs/artex-e2e4-short-node-lab.log`: log of the run
- `logs/artex-e2e4-short-report.zip`: log of the run
- `logs/artex-e2e4-short-response.json`: log of the run
- `logs/artex-e2e4-short-runner.log`: log of the run
- `logs/artex-e2e4-short2-gateway.log`: log of the run
- `logs/artex-e2e4-short2-node-lab.log`: log of the run
- `logs/artex-e2e4-short2-report.zip`: log of the run
- `logs/artex-e2e4-short2-response.json`: log of the run
- `logs/artex-e2e4-short2-runner.log`: log of the run
- `logs/planner-transcript.jsonl`: log of the run
- `logs/readtime-check.txt`: log of the run
- `logs/watch-short.log`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 7 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_083903Z_labartex_f2b96ed`
