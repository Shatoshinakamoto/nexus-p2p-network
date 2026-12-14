# 2026-12-12_134830Z_offline-lab_25eb672 — offline lab e2e with no network (unshare -rn) and all six toolbox tools required

- **Date (UTC) / duration:** 2026-12-12T13:48:30Z / 14.3 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** 25eb672347668fae5f730a23d5e164ac236b81f7 / claude/project-thread-iq0mie
- **Area / components under test:** offline-lab (e2e test)
- **Machine:** cloud container

## What was tested and why

End-to-end p2plab catalog/plan/scan on planted fixtures inside a network namespace with only lo: every required tool must run with no tool errors, the report must not contain the planted secret or the target path, and the tool plan must be explained.

## How it was run

scripts/offline_lab_e2e.py --offline --require-tools semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck with the toolbox binaries first on PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `25eb67234766` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134830Z_offline-lab_25eb672`
