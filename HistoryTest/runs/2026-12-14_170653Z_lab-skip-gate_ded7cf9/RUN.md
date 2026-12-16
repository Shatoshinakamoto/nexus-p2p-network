# 2026-12-14_170653Z_lab-skip-gate_ded7cf9 — PRC-H-01 skip gate wired into local runners: gate controls on real reports

- **Date (UTC) / duration:** 2026-12-14T17:06:53Z / not recorded
- **Requested by / task or thread:** PRC-H-01 (BUILD)
- **Commit / branch / PR:** ded7cf97c4d634ed5c59a6cda77483537fbdf3fa (plus uncommitted changes) / not recorded
- **Area / components under test:** lab-skip-gate (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Verify the PRC-E-09 required-tests gate that scripts/test-all.sh and scripts/test-all.ps1 now run: it must pass on clean reports and fail (exit 1) when a required Go or Python test is skipped, renamed or removed, and exit 2 (fail closed) on an empty required list.

## How it was run

Ran the gate with --required scripts/required-tests.txt against go test -json reports from the real node/gateway/clients Go suites and a pytest JUnit report from the real node Python suite, plus negative reports with one required Python test skipped, one required Go test renamed and one removed, and an empty required list. Ran scripts/test_check_required_tests.py (24 tests) and go test ./internal/lab/ .

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Clean reports: GATE PASSED 1102/1102 exit 0. One required Python test forced skipped: exit 1 (SKIPPED). Required Go test renamed: exit 1 (NOT FOUND). Required Go test removed: exit 1 (NOT FOUND). Empty required list: exit 2. Gate unit tests 24/24 OK. Lab package: ok. Node Go 905 pass/0 fail/19 skip; gateway Go 1949 pass/0 fail/28 skip; clients Go 25 pass/0 fail/1 skip; node Python 1037 passed/53 skipped.

passed 1102, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ded7cf97c4d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate-evidence.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-evidence.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_170653Z_lab-skip-gate_ded7cf9`
