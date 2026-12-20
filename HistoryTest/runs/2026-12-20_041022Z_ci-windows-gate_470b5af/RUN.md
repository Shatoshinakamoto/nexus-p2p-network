# 2026-12-20_041022Z_ci-windows-gate_470b5af — Windows skip-gate fix: 8.3 temp path + [windows-unelevated] tag (Linux-side checks)

- **Date (UTC) / duration:** 2026-12-20T04:10:22Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** 470b5af5d7d4bd94877485e143271791395c4556 / main
- **Area / components under test:** ci-windows-gate (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/test-all (windows-latest) failed on main 45a7fe00 (job 156049263228) and on PR #748: gate reported TestOpenLogFile and TestJobCannotEndAProtectedRunner SKIPPED. Checks the fix from Linux; the Windows run itself is pending GitHub and the PC.

## How it was run

gate unit tests; gate on the Linux replay reports (linux view, windows view elevated/unelevated); GOOS=windows go vet + go test -c for cmd/p2psandbox and internal/sandbox; gofmt go1.27.5; DCO; gitleaks on the new commit.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gate unit tests 36 OK; Linux gate passed 1061; windows view counts 45 elevated / 46 unelevated as expected (no Windows reports on Linux); Windows cross-build and vet ok; gofmt clean.

passed 36, failed 0, skipped 0.

## Failures and analysis

Not run on Windows here: the two tests' behavior on windows-latest is verified by the GitHub run after push and by the PC batch.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `470b5af5d7d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/winfix-checks.log`: log of the run
- `logs/winfix-gatetests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_041022Z_ci-windows-gate_470b5af`
