# 2026-12-12_134812Z_lab-catalog_25eb672 — offline lab: tool catalogue, selector, runner health checks, redaction (go test ./internal/lab/) with real tools on PATH

- **Date (UTC) / duration:** 2026-12-12T13:48:12Z / 11.9 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** 25eb672347668fae5f730a23d5e164ac236b81f7 / claude/project-thread-iq0mie
- **Area / components under test:** lab-catalog (unit test)
- **Machine:** cloud container

## What was tested and why

B1 unit tests for internal/lab after the gitleaks dependency bump: catalogue validation, explained selector (requires gate), minimal per-tool env, output health checks, scratch dir outside target, report redaction, 27 hostile catalogue cases, and real-tool runs of semgrep, bandit, gosec, gitleaks, flawfinder, shellcheck.

## How it was run

go test -count=1 -v in P2P-AI-Nodes/Go with the toolbox binaries (gosec/gitleaks rebuilt from deploy/lab/gotools at this commit with Go 1.27.5, semgrep/bandit from the hash-locked venv) first on PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 11.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134812Z_lab-catalog_25eb672`
