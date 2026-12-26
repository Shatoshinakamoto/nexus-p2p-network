# 2026-12-22_184220Z_sandbox-job-env_be37089 — Sandbox runner: a job's variables stay with its command (Go and Rust, Linux and Windows programs under Wine)

- **Date (UTC) / duration:** 2026-12-22T18:42:20Z / 310.8 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** be370899bd88d5914f1329f7487137eb0ece7c9d / not recorded
- **Area / components under test:** sandbox-job-env (integration test)
- **Machine:** cloud container

## What was tested and why

The fix of 2026-12-22 for the Windows job runner with a helper program (docs/SECURITY-LOG.md): a job's variables must not become settings of the runner's helper process, of the helper program or of its library, and a helper's own words must not reach the job's result. Also the weaker form for the Windows VM and Linux.

## How it was run

job_env_check.sh (attached): format and vet, the Go tests of the two sandbox packages with the race detector, the Rust tests, both Windows test programs and both real Windows programs together, 36 deliberate changes in copies of the code that a test must notice, and the whole Go node module with the race detector. The Windows programs are built with mingw-w64 and run under Wine 9.0. Wine is not Windows: nine Go tests that need the low integrity label or real junctions are left out by name, and no elevated run is possible. A check on a Windows computer is still to come.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 150, failed 0, skipped 9; exit code 0; duration 310.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash job_env_check.sh <checkout> <folder of the attached files> ; needs Go 1.27.5, Rust, mingw-w64 and Wine

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/job_env_check.sh`: other evidence
- `artifacts/job_env_faults_go.py`: other evidence
- `artifacts/job_env_faults_rust.py`: other evidence
- `artifacts/main.go`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184220Z_sandbox-job-env_be37089`
