# 2026-12-13_154656Z_labartex-idle-activity_11d1717 — ARTEX rerun with the idle timer fixed at 11d17172: overall result, logs, report and transcripts

- **Date (UTC) / duration:** 2026-12-13T15:46:56Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 11d17172ad68126cd1cb23cc5dcb72a7fb5e8521 / not recorded
- **Area / components under test:** labartex-idle-activity (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the activity-based idle timer lets the unmodified branch finish complete, with all three planted faults reported.

## How it was run

Branch unchanged, lab image rebuilt, node image reused because no node code changed, offline-lab-artex profile only, static mode, native tools on, default findings gate, 1800 s limit, --strip-comments, idle grace at its 300 s default.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 findings, 3 of 3 planted faults in report.md and the SARIF file, no false positives: os_command_injection, sqli, credential. Exit 0, Postgres stopped cleanly, self-test, canaries and attestation passed. The timer did not cut working agents off. Outcome partial, 1742 s.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 The run reached its time budget about 46 s before the idle timer would have settled it, so the default gate fails. 2 The CWE column is empty and the SARIF rule ids carry no CWE number, because this time the model used names instead of CWE ids. 3 34 of 205 model calls failed with HTTP 500 from Ollama; the reason is not logged. 4 Findings still name the folder, not app.py and a line.

## Verdict: partial

Everything asked for except a complete outcome.

## How to reproduce

Check out commit `11d17172ad68` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-idle-gateway.log`: log of the run
- `logs/artex-e2e-idle-node-lab.log`: log of the run
- `logs/artex-e2e-idle-report.zip`: log of the run
- `logs/artex-e2e-idle-response.json`: log of the run
- `logs/artex-e2e-idle-runner.log`: log of the run
- `logs/idle-findings.sarif`: log of the run
- `logs/idle-report.md`: log of the run
- `logs/transcripts.jsonl`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_154656Z_labartex-idle-activity_11d1717`
