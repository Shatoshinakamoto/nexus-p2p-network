# 2026-12-13_143033Z_labartex-gate-fixes_793c245 — ARTEX gate run at 793c2457: overall result, logs, report and transcripts

- **Date (UTC) / duration:** 2026-12-13T14:30:33Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 793c245746daee97531d27577248cbbc6b406698 / not recorded
- **Area / components under test:** labartex-gate-fixes (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the unmodified branch lets ARTEX find the planted faults when the fixture's comments are stripped.

## How it was run

Branch unchanged, lab and node images rebuilt, offline-lab-artex profile only, static mode, native tools on, default findings gate, 1800 s limit, --strip-comments. target-stripped.py is the copy the same function produces.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 findings, 3 of 3 planted faults, no false positives: CWE-89, CWE-78, CWE-798. Outcome partial, 1744 s. Self-test, canaries and attestation passed with no manual permission change. 41 of 58 answered broker calls returned native tool calls and no answer was cut off; 4 further model calls failed with an error from the model server.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 ARTEX could not close its goal, so the run idled to the limit. 2 Exit -1, because the driver never stops Postgres; the new sweep only runs as PID 1, and PID 1 is p2psandbox. 3 Findings still name the folder, not app.py and a line.

## Verdict: partial

Real findings on the unmodified branch, but the script's default gate fails a run that does not complete.

## How to reproduce

Check out commit `793c245746da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-gate-gateway.log`: log of the run
- `logs/artex-e2e-gate-node-lab.log`: log of the run
- `logs/artex-e2e-gate-report.zip`: log of the run
- `logs/artex-e2e-gate-response.json`: log of the run
- `logs/artex-e2e-gate-runner.log`: log of the run
- `logs/gate-findings.sarif`: log of the run
- `logs/gate-report.md`: log of the run
- `logs/target-stripped.py`: log of the run
- `logs/transcripts.jsonl`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 5 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_143033Z_labartex-gate-fixes_793c245`
