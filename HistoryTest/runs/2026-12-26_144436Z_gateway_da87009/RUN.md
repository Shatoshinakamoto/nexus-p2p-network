# 2026-12-26_144436Z_gateway_da87009 — CI on windows-latest: the audit catalogue lost its bytes in the checkout

- **Date (UTC) / duration:** 2026-12-26T14:44:36Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** da87009a32a81480ef9e1e857924d0085aaecac4 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** CI runner

## What was tested and why

scripts/test-all.ps1 on pull request 821.

## How it was run

GitHub Actions run 51960389070, windows-latest, core.autocrlf=true.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

TestAuditPlanRoute: got 500, the catalogue did not match its pinned digest.

passed not counted, failed 1, skipped not counted.

## Failures and analysis

Product fault on Windows builds: the JSON file was checked out with CRLF. Repaired with a .gitattributes rule. Reproduced in a clone with core.autocrlf=true: auditplan fails before the rule; after it auditplan and TestAuditPlanRoute pass.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `da87009a32a8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/w.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144436Z_gateway_da87009`
