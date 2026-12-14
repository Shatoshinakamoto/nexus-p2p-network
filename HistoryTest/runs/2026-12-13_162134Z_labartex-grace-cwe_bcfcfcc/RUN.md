# 2026-12-13_162134Z_labartex-grace-cwe_bcfcfcc — ARTEX full container e2e at bcfcfcc1: overall result, logs, report and transcripts

- **Date (UTC) / duration:** 2026-12-13T16:21:34Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** bcfcfcc18c1227fe4b91d09340272e7654502529 / not recorded
- **Area / components under test:** labartex-grace-cwe (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the unmodified branch ends complete under the default gate, with all three planted faults and their CWE ids.

## How it was run

Branch unchanged, lab image rebuilt, node image reused because no node code changed, offline-lab-artex profile only, static mode, native tools on, default findings gate, 1800 s limit, --strip-comments, idle grace not set.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Script verdict PASS: outcome complete, exit 0, 1234 s. 3 findings, 3 of 3 planted faults, no false positives: CWE-78, CWE-89, CWE-798, each in the report's CWE column and in the SARIF message text. Postgres stopped cleanly; self-test, canaries and attestation passed.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None that fail the run. Open points: 1 The 120 s idle default was not exercised, because ARTEX closed its own goal first. 2 52 of 179 model calls failed with HTTP 500 from Ollama; the reason is not logged. 3 Findings still name the folder, not app.py and a line. 4 SARIF rule ids vary from run to run, because they use the model's own wording.

## Verdict: pass

Every condition of the default gate was met on the unmodified branch.

## How to reproduce

Check out commit `bcfcfcc18c12` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-grace-gateway.log`: log of the run
- `logs/artex-e2e-grace-node-lab.log`: log of the run
- `logs/artex-e2e-grace-report.zip`: log of the run
- `logs/artex-e2e-grace-response.json`: log of the run
- `logs/artex-e2e-grace-runner.log`: log of the run
- `logs/grace-findings.sarif`: log of the run
- `logs/grace-report.md`: log of the run
- `logs/transcripts.jsonl`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_162134Z_labartex-grace-cwe_bcfcfcc`
