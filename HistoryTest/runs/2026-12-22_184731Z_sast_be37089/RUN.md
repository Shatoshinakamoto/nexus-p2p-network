# 2026-12-22_184731Z_sast_be37089 — SAST gate: gosec for Linux, Windows and macOS, with the workflow's own steps

- **Date (UTC) / duration:** 2026-12-22T18:47:31Z / 250.9 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** be370899bd88d5914f1329f7487137eb0ece7c9d / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

The CI job sast after the change of 2026-12-22: one gosec report per Go module and target system, and a gate that names every report (docs/commands/sast-gate.md).

## How it was run

sast_like_ci.py (attached) reads the scan step and the gate step from .github/workflows/ci-cd.yml and runs them unchanged in a clean checkout of this commit, with gosec v2.31.0 (built with Go 1.27.5), Bandit 1.9.4 and Semgrep 1.184.0. Then the gate must stop three times: one report missing, an empty list of systems, and a report that says some code was not read. The gate's own tests ran before.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0; exit code 0; duration 250.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 sast_like_ci.py <clean checkout> <GOPATH with bin/gosec> <folders with bandit and semgrep>

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sast_like_ci.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184731Z_sast_be37089`
