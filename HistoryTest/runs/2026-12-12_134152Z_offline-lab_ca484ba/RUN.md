# 2026-12-12_134152Z_offline-lab_ca484ba — offline lab e2e with no network: catalogue, plan, scan with 6 toolbox tools, redaction, fail-closed guard

- **Date (UTC) / duration:** 2026-12-12T13:41:52Z / 32.4 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** ca484ba93f8c28b0456f7cb4b09e0e5b117f3eb3 / claude/project-thread-iq0mie
- **Area / components under test:** offline-lab (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/offline_lab_e2e.py --offline --require-tools semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck: p2plab catalog/plan/scan run inside a fresh network namespace (unshare -rn, no interfaces), the six static toolbox tools must run with zero tool errors, no report file may hold the planted secret or the target path, the report must have a tool plan, and p2psandbox lab mode must refuse to start in a networked environment.

## How it was run

Toolbox tools on PATH as the Dockerfile builds them (gosec/gitleaks from deploy/lab/gotools with Go 1.27.5; semgrep/bandit from the hash lock; Debian 13 flawfinder/shellcheck). P2P_LAB_SEMGREP_RULES defaults to deploy/lab/semgrep-rules.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 32.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

PATH=<toolbox tools>:$PATH python3 -I scripts/offline_lab_e2e.py --offline --require-tools semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134152Z_offline-lab_ca484ba`
