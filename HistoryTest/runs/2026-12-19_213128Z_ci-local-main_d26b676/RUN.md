# 2026-12-19_213128Z_ci-local-main_d26b676 — Local replay of the 5 red main checks (Go 1.27.5 gofmt, skip gate, Go tests, pytest, gitleaks full history)

- **Date (UTC) / duration:** 2026-12-19T21:31:28Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** d26b6764e0c14e127b44ebac6deadffaa20447c3 / not recorded
- **Area / components under test:** ci-local-main (integration test)
- **Machine:** cloud container

## What was tested and why

Main 8de208e0 was red on GitHub in Go (P2P-AI-Nodes/Go) gofmt, scripts/test-all ubuntu (skip gate NOT FOUND for 46 Windows-only ids), test-all windows (CRLF on two byte-compared signature vectors) and Secret scan (gitleaks false positive on a public USDC address). This run replays those jobs on the fix commit before pushing (owner rule: green locally first).

## How it was run

GOTOOLCHAIN=go1.27.5; real 1.27.5 gofmt -l on Clients/Gateways/Nodes Go; go test -json ./... on all three Go modules; go vet on Nodes; pytest -q --junitxml on P2P-AI-Nodes/Python; check_required_tests.py over those reports for --platform linux (and windows, expected to list only the 46 Windows-only ids since Windows reports are not available here); gate unit tests; gitleaks 8.30.1 git --config .gitleaks.toml over full (unshallowed) history; check_dco.py; bash -n; docs bundle + API docs checks. Windows test-all itself needs the PC or GitHub.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gofmt clean x3; Go gateways/nodes/clients rc=0; pytest 1082 passed, 8 skipped (platform skips); GATE PASSED 1061 required patterns on linux; windows-platform view lists exactly the 46 tagged ids as not found (expected, no Windows reports here); gate unit tests 31 OK; gitleaks no leaks over full history; DCO 1 commit 0 unsigned.

passed 6, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

bash /tmp/p2p-gate.sh equivalent: see command.txt; gitleaks git --config .gitleaks.toml --redact --exit-code 1 .

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate-replay.log`: log of the run
- `logs/gate-unit.log`: log of the run
- `logs/gitleaks-full-history.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_213128Z_ci-local-main_d26b676`
