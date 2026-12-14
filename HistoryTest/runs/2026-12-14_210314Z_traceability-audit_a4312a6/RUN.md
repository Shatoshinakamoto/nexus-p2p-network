# 2026-12-14_210314Z_traceability-audit_a4312a6 — PRC-H-13 status-symbol vs run verdict: build, negative control, clean matrix re-run

- **Date (UTC) / duration:** 2026-12-14T21:03:14Z / not recorded
- **Requested by / task or thread:** PRC-H-13 (BUILD)
- **Commit / branch / PR:** a4312a67d9dad8dfd3c632ae28e3211c436cd35c (plus uncommitted changes) / not recorded
- **Area / components under test:** traceability-audit (build test)
- **Machine:** CI runner

## What was tested and why

Verify the new audit check that a row's status symbol agrees with its cited run verdict: the real matrix must stay clean, and a synthetic matrix must flag a ✅ row whose cited runs are all partial.

## How it was run

Ran python3 -I scripts/audit_traceability.py --out docs/audits/traceability-audit-2026-12-14.md on the real matrix. Then built a synthetic matrix in a temp tree with three rows: R-999 (✅ citing only a partial run), R-997 (✅ citing a pass run) and R-998 (🟡 citing partial and pass); ran the audit with --check against the committed script in a clean git archive of HEAD. The synthetic rows were removed afterwards. Also re-ran the audit and unit suites (test_audit_traceability.py, test_local_ci.py).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Real matrix: 54 rows, 140 references, 0 broken, exit 0. Negative control: R-999 flagged 'symbol-verdict: a ✅ row cites only partial runs', --check exit 1; R-997 and R-998 clean, exit 0. Clean matrix exit 0. Unit suites OK (audit 14/14, local ci 27 tests OK, 5 skipped). Committed blob compiles OK and re-verified from a clean git archive of HEAD: 54 rows, 140 references, 0 broken.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/audit_traceability.py --out docs/audits/traceability-audit-2026-12-14.md; python3 -I -m unittest discover -s scripts -p 'test_audit_traceability.py'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_210314Z_traceability-audit_a4312a6`
