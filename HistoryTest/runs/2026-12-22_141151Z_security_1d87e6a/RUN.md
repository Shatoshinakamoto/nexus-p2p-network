# 2026-12-22_141151Z_security_1d87e6a — Secret scan of the whole history and SAST gate on main, as the two CI jobs run them

- **Date (UTC) / duration:** 2026-12-22T14:11:51Z / 61.2 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 1d87e6a27b0673fa6861c39263848b9c6a655feb / not recorded
- **Area / components under test:** security (scan test)
- **Machine:** cloud container

## What was tested and why

Whether the two scans that image publishing now waits for are green on current main. A leftover finding would stop publishing. The history scan also covers the commits whose images were published on 2026-12-21 and 2026-12-22 with a red scan.

## How it was run

gitleaks 8.30.1 over every commit reachable from this branch, with the reviewed list of this branch. SAST reports made just before with the commands of the workflow's sast job: Bandit 1.9.4, gosec v2.30.0 built with go1.27.5, Semgrep 1.184.0 (p/default). A gosec binary built with an older Go skips packages it cannot load and reports baseline entries as gone, so it must be built with the Go version of the job.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 61.2 s.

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
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141151Z_security_1d87e6a`
