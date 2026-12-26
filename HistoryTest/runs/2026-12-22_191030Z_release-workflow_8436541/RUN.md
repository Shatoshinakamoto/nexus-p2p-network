# 2026-12-22_191030Z_release-workflow_8436541 — Release workflow: five programs built, and the cases in which a job must stop

- **Date (UTC) / duration:** 2026-12-22T19:10:30Z / 83.5 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 84365415108ca24470859e65d1e3acf82aa07e33 / not recorded
- **Area / components under test:** release-workflow (build test)
- **Machine:** cloud container

## What was tested and why

The change of 2026-12-22 to .github/workflows/release.yml (docs/SECURITY-LOG.md): a program that does not build stops the release, each program is checked to be the committed code for its system, and only a job without a checkout may write to the release.

## How it was run

check.sh (attached): the tests that hold the shape of the workflow; then release_step_check.py takes the scripts of the jobs binaries-multi-os and binaries-upload out of release.yml and runs them in fresh shallow clones of this commit: five builds with Go 1.27.5, the start of the Linux program, a source file that does not compile, a changed checkout, and the upload with a stand-in for gh that only prints what it was asked (six files, a changed file, a missing one, four programs, a file too many, a failing upload).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 83.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash check.sh in the repository root, release_step_check.py next to it; needs Go 1.27.5 and PyYAML

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/check.sh`: other evidence
- `artifacts/release_step_check.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_191030Z_release-workflow_8436541`
