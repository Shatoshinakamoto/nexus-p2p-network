# 2026-12-26_231655Z_runtime_0000000 — Long texts through a node: questions about a text of 139014 characters

- **Date (UTC) / duration:** 2026-12-26T23:16:55Z / not recorded
- **Requested by / task or thread:** Full PC test pass
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** runtime (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Private Ollama store on A:. Long texts through a node: questions about a text of 139014 characters

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB, normal user, files on A:. Steps for long texts.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Default settings: 2 of 3 facts right, 693 s. Parts of 1500 tokens: 3 of 3 right, 910 s.

passed 5, failed 1, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

With default settings one fact was missed. Ollama 0.40.26 writes manifests-v2, which the engine did not read then. The tested commit is not recorded here.

## How to reproduce

Check out commit `0000000` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/result.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_231655Z_runtime_0000000`
