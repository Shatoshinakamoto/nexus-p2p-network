# 2026-12-13_113238Z_labartex_66cd4eb — ARTEX container e2e with gpt-oss:20b at 66cd4ebb: overall result, logs and prompt replays

- **Date (UTC) / duration:** 2026-12-13T11:32:38Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 66cd4ebb3bdff263c5047d6bc113f8105ef22fb1 / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether gpt-oss:20b drives ARTEX to a real finding over the full container path.

## How it was run

Run 1: branch unchanged, 1800 s limit. Run 2: the same with a local broker patch in the node image. Static mode, offline-lab-artex profile only. Afterwards the recorded planner prompt was sent six times to the model with the tools as prompt text, and six times with them in Ollama's own tools field.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both runs: 0 findings, attestation passed. The target was not read in either run. Replay with tools as text: 6 of 6 answers had empty content and a native tool call, 3 of them with the parameter schema instead of values. Replay with the tools field: 5 of 6 answers called add_intent with a real summary, though 3 of those put a path in asset_ids, which the replay's schema defines as integers.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

The lab broker drops native tool calls, so gpt-oss:20b cannot drive ARTEX on this branch.

## Verdict: fail

No finding, so the findings gate is not met. The model has not had a fair test yet.

## How to reproduce

Check out commit `66cd4ebb3bdf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/artex-e2e-gptoss-gateway.log`: log of the run
- `logs/artex-e2e-gptoss-node-lab.log`: log of the run
- `logs/artex-e2e-gptoss-patched-gateway.log`: log of the run
- `logs/artex-e2e-gptoss-patched-node-lab.log`: log of the run
- `logs/artex-e2e-gptoss-patched-report.zip`: log of the run
- `logs/artex-e2e-gptoss-patched-response.json`: log of the run
- `logs/artex-e2e-gptoss-patched-runner.log`: log of the run
- `logs/artex-e2e-gptoss-report.zip`: log of the run
- `logs/artex-e2e-gptoss-response.json`: log of the run
- `logs/artex-e2e-gptoss-runner.log`: log of the run
- `logs/broker-tool-calls.patch`: log of the run
- `logs/replay-native-tools.txt`: log of the run
- `logs/replay-planner-prompt.txt`: log of the run
- `logs/transcripts.jsonl`: log of the run
- `logs/watch.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 5 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_113238Z_labartex_66cd4eb`
