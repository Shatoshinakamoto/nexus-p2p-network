# 2026-12-14_202459Z_full-runner-gate_8fcca5b — Full scripts/test-all.ps1 end-to-end with the PRC-E-09 skip gate (PRC-H-01)

- **Date (UTC) / duration:** 2026-12-14T20:24:59Z / not recorded
- **Requested by / task or thread:** PRC-H-01 (BUILD)
- **Commit / branch / PR:** 8fcca5b07 / main (direct commits)
- **Area / components under test:** full-runner-gate (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Run the whole local test runner scripts/test-all.ps1 (gateway core TS, gateway conformance, clients TS/Python, node Rust/TS/C++/C++, runtime C++, web) and confirm it reaches the PRC-E-09 required-tests gate with a clean exit 0, so the runner is green on the owner's Windows PC with the PRC-H-01 gate wired in. This is the end-to-end runner evidence that complements the gate-only run 2026-12-14_170653Z_lab-skip-gate_ded7cf9.

## How it was run

pwsh -NoProfile -File scripts/test-all.ps1, logged to C:/work/prc-h01/test-all-final.log. The runner builds and runs every component, captures go test -json / JUnit reports, then calls scripts/check_required_tests.py --required scripts/required-tests.txt --report <each report> before declaring success.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit code 0. All component suites pass: gateway core TS, gateway conformance, clients TS/Python, node Rust/TS/C++/C++, runtime C++, web. Then: '==> Required-tests gate (skip gate, PRC-E-09)' / 'GATE PASSED: 1102 required pattern(s) present and passing' / 'All component tests passed.'

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

pwsh -NoProfile -File scripts/test-all.ps1 (full runner). Exit 0 with 'All component tests passed.' and 'GATE PASSED: 1102 required pattern(s) present and passing'.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test-all-final.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_202459Z_full-runner-gate_8fcca5b`
