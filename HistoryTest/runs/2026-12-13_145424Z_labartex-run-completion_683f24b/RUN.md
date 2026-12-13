# 2026-12-13_145424Z_labartex-run-completion_683f24b — ARTEX confirming run at 683f24bf: overall result, logs, report and transcripts

- **Date (UTC) / duration:** 2026-12-13T14:54:24Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 683f24bfb6da724554b64ec44b7a888cdd7f1e4f / not recorded
- **Area / components under test:** labartex-run-completion (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the unmodified branch now ends complete, with findings and exit 0.

## How it was run

Branch unchanged, lab and node images rebuilt, offline-lab-artex profile only, static mode, native tools on, default findings gate, 1800 s limit, --strip-comments, idle grace at its 300 s default.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Script verdict PASS: outcome complete, exit 0, 326 s, Postgres stopped cleanly, self-test, canaries and attestation passed. But 1 finding, 1 of 3 planted faults: CWE-798. SQL injection and command injection were observed by the worker and are missing from the report.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 The idle timer only watches the task status text, which stayed unchanged while agents worked, so it acted as a fixed limit of about 300 s and stopped three active workers. 2 A settle with at least one finding is reported as complete, so the cut-off run passes the gate. 3 15 model calls failed with HTTP 500 from Ollama; its log gives no reason.

## Verdict: partial

Exit code and Postgres are fixed, but complete is not true for this run.

## How to reproduce

Check out commit `683f24bfb6da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-completion-gateway.log`: log of the run
- `logs/artex-e2e-completion-node-lab.log`: log of the run
- `logs/artex-e2e-completion-report.zip`: log of the run
- `logs/artex-e2e-completion-response.json`: log of the run
- `logs/artex-e2e-completion-runner.log`: log of the run
- `logs/completion-findings.sarif`: log of the run
- `logs/completion-report.md`: log of the run
- `logs/transcripts.jsonl`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_145424Z_labartex-run-completion_683f24b`
