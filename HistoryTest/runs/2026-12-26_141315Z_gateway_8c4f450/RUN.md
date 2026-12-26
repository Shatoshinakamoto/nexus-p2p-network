# 2026-12-26_141315Z_gateway_8c4f450 — Gateway race tests, code scan, script checks and secret scan after merging main 1c9a22df5

- **Date (UTC) / duration:** 2026-12-26T14:13:15Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 8c4f450cdfb3dc189e15200618f8435edf63a685 / PR 817
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Main got the Windows gateway repair while pull request 817 waited, so the merged tree was tested again before the push.

## How it was run

All gateway tests built with -race; internal/gateway in three parts side by side, the other packages next to them. SAST gate (Bandit, gosec for Linux, Windows and macOS, Semgrep), the 19 steps of the script job, and gitleaks over the history of HEAD as CI does it.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2,576 test results passed, 20 skipped, 0 failed. SAST gate: 229 findings, all reviewed, 0 new. Script steps: 19 of 19 ok. Secret scan: no leaks.

passed 2576, failed 0, skipped 20.

## Failures and analysis

None. Not run here: Windows and desktop jobs and the compose smoke test; GitHub runs them. Node and client code did not change in the merge.

## Verdict: pass

Everything that ran passed.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...; scripts/sast_gate.py check as in ci-cd.yml; gitleaks git --config .gitleaks.toml --log-opts='--full-history --diff-filter=tuxdb HEAD' .

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast.log`: log of the run
- `logs/scripts.log`: log of the run
- `logs/secret-scan.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gateway-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141315Z_gateway_8c4f450`
