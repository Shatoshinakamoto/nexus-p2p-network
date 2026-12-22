# 2026-12-22_170847Z_sast_6726078 — SAST gate with gosec v2.31.0: complete scans of all three Go modules, no finding without a review

- **Date (UTC) / duration:** 2026-12-22T17:08:47Z / 12.2 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 6726078cc4536035028c840fc646bfdfa863a0ad / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

The gate after its change of 2026-12-22 (docs/commands/sast-gate.md): its own tests, the reports of all three scanners against the reviewed baseline, and the refusal of a report from gosec v2.30.0 that says it could not read all of the code.

## How it was run

gosec v2.31.0 (built with Go 1.27.5) scans the three Go modules in this run. The Bandit 1.9.4 and Semgrep 1.184.0 (p/default) reports were made with the commands of the CI job on the same product code at 17:02 and 17:05 UTC. The last step expects exit code 2 for the old report.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 12.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the commands of the job sast in .github/workflows/ci-cd.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate_all.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_170847Z_sast_6726078`
