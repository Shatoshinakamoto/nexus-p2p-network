# 2026-12-13_133157Z_labartex-native-tools_62c5c90 — ARTEX with gpt-oss:20b and native tools at 62c5c906: overall result, logs and transcripts

- **Date (UTC) / duration:** 2026-12-13T13:31:57Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 62c5c9064d31158fe0031883f777fc84215d0a03 / not recorded
- **Area / components under test:** labartex-native-tools (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether gpt-oss:20b drives ARTEX to a real finding over the full container path with native tool calls.

## How it was run

Static mode, offline-lab-artex profile only, 1800 s limit. Run 1 used the branch unchanged; runs 2 to 4 had a local permission fix; run 4 also had a 32768-token context. Static, not dynamic, because compose does not pass P2P_LAB_TARGET_CMD, so the target app would not be running.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Branch unchanged: 0 findings, the source is not readable. With the permission fix and the larger context: outcome complete, 5 findings for 3 planted faults (CWE-89, CWE-78, CWE-798).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 grantAgentRead opens the source to others but not to the agents' own group. 2 A 16384-token context is too small for ARTEX's 48 tools. 3 The runner reports exit -1 after a completed run. 4 Findings name the folder and line 0, not app.py and a line.

## Verdict: fail

The unmodified branch does not pass, and run 4 still failed the script's status check. The findings themselves are real reports of the planted faults.

## How to reproduce

Check out commit `62c5c9064d31` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-native-gateway.log`: log of the run
- `logs/artex-e2e-native-node-lab.log`: log of the run
- `logs/artex-e2e-native-read-32k-gateway.log`: log of the run
- `logs/artex-e2e-native-read-32k-node-lab.log`: log of the run
- `logs/artex-e2e-native-read-32k-runner.log`: log of the run
- `logs/artex-e2e-native-read-ctx32k-gateway.log`: log of the run
- `logs/artex-e2e-native-read-ctx32k-node-lab.log`: log of the run
- `logs/artex-e2e-native-read-ctx32k-report.zip`: log of the run
- `logs/artex-e2e-native-read-ctx32k-response.json`: log of the run
- `logs/artex-e2e-native-read-ctx32k-runner.log`: log of the run
- `logs/artex-e2e-native-read-gateway.log`: log of the run
- `logs/artex-e2e-native-read-node-lab.log`: log of the run
- `logs/artex-e2e-native-read-report.zip`: log of the run
- `logs/artex-e2e-native-read-response.json`: log of the run
- `logs/artex-e2e-native-read-runner.log`: log of the run
- `logs/artex-e2e-native-runner.log`: log of the run
- `logs/ollama-token-counts.txt`: log of the run
- `logs/run4-findings.sarif`: log of the run
- `logs/run4-report.md`: log of the run
- `logs/source-group-read.patch`: log of the run
- `logs/transcripts-run1.jsonl`: log of the run
- `logs/transcripts-run2.jsonl`: log of the run
- `logs/transcripts-run3.jsonl`: log of the run
- `logs/transcripts-run4.jsonl`: log of the run
- `logs/watch-run1.log`: log of the run
- `logs/watch-run2.log`: log of the run
- `logs/watch-run3.log`: log of the run
- `logs/watch-run4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 11 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_133157Z_labartex-native-tools_62c5c90`
