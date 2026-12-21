# 2026-12-21_131347Z_node-python_62a1258 — Python node suite with job attestation (NSR-33b port)

- **Date (UTC) / duration:** 2026-12-21T13:13:47Z / 194.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 62a12582ae600824fee1e825866025548f3233d2 / not recorded
- **Area / components under test:** node-python (unit test)
- **Machine:** cloud container

## What was tested and why

Full Python node pytest suite after adding p2pnode/job_attest.py (paid-job co-signing, same format as the Go node). tests/test_job_attest.py checks the shared Go vector byte for byte, executor signing only for paid jobs, and refusal of malformed values.

## How it was run

python3 -m pytest -q in P2P-AI-Nodes/Python (the CI step)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 194.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Python && python3 -m pytest -q

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_131347Z_node-python_62a1258`
