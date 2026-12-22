# 2026-12-22_141150Z_ci_1d87e6a — Publish gate in the CI workflow: images wait for the secret scan and the SAST gate

- **Date (UTC) / duration:** 2026-12-22T14:11:50Z / 0.1 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 1d87e6a27b0673fa6861c39263848b9c6a655feb / not recorded
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

That the job which pushes container images waits for component-stack, compose-smoke, secret-scan and sast, that nothing lets it run after a red gate, and that the cancel and time-limit rules from earlier today still hold.

## How it was run

Python standard library only; the workflow file is read as text. The same publish rule was run by hand against the workflow file of main before this change: it reports 'build-images does not wait for sast, secret-scan', as it should.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1d87e6a27b06` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141150Z_ci_1d87e6a`
