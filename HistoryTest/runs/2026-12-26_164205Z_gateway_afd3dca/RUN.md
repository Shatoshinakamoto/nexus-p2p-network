# 2026-12-26_164205Z_gateway_afd3dca — All local checks of the second fault branch on main d1981e10a

- **Date (UTC) / duration:** 2026-12-26T16:42:05Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** afd3dcac4 / claude/project-thread-asvsel
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Sections B to E of the fault list together with main after pull request 817, plus the repair for test-all on a computer without Pillow and the desktop's file list.

## How it was run

Go suites with -race, Python node, desktop core and app, web app, SAST gate, script job, gitleaks over the history of HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go: gateway 2,618 (2,132 in the main package and 486 in the others), nodes 1,892, client 30. Python node 1,086. Desktop core as in core.log, local CI runner 29. SAST gate 0 new findings, 19 of 19 script steps, web and desktop app pass, no leaks.

passed 5785, failed 0, skipped 45.

## Failures and analysis

The desktop's file list was 34 files behind main and this branch; updated, the check passes. The early Pillow check in test-all.ps1 was not run here because there is no PowerShell; the Linux script was, with a Python that lacks Pillow.

## Verdict: pass

Everything that can run here passes.

## How to reproduce

The jobs of .github/workflows/ci-cd.yml; python3 -I scripts/setup_bundle.py check.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core.log`: log of the run
- `logs/desk.log`: log of the run
- `logs/leaks.log`: log of the run
- `logs/pynode.log`: log of the run
- `logs/sast2.log`: log of the run
- `logs/scripts2.log`: log of the run
- `logs/web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/go-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164205Z_gateway_afd3dca`
