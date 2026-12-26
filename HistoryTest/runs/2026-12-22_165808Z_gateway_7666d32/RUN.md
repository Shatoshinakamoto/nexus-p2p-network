# 2026-12-22_165808Z_gateway_7666d32 — The gateway's Windows build under Wine: the 35 tests that were red on windows-latest

- **Date (UTC) / duration:** 2026-12-22T16:58:08Z / 123.4 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 7666d32c71b7921e11aedf46900f6c4366c9cd41 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

The Windows build of the gateway tests and of the packages this change touches. GitHub's windows-latest job for commit 276a52e08 (CI run 51073537715) had 35 failed tests in internal/gateway; the names are in artifacts/ci-failed-tests.txt. Also the node's benchprov package, whose configuration test had never run on Windows before.

## How it was run

artifacts/record_wine.sh: test programs built with GOOS=windows and run with Wine 9.0 (64 bit) in the cloud container; internal/gateway in four parts at the same time. Wine is not Windows; the windows-latest job after the merge is the real check.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1774, failed 6, skipped 54 (tests); exit code 1; duration 123.4 s.

## Failures and analysis

Six tests fail because of Wine, not because of the gateway. TestAccountsFeedConfig, TestAccountsFeedEndToEnd, TestAccountsFeedStaleOff and TestCommonsDeleteAndPersistence need owner-only files, and Wine reports every file as readable by Everyone. TestCoordFileFailsClosed needs a symbolic link, and Wine reports success without making one. TestLANDiscoveryServesTheAdvertAndAnswers needs a UDP control call that Wine does not have (error 10045). None of the six was red on windows-latest.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Wine 9.0 with its own prefix (WINEPREFIX) and Go 1.27.5; from the repository root: bash HistoryTest/runs/<this run>/artifacts/record_wine.sh.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ci-failed-tests.txt`: other evidence
- `artifacts/record_wine.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_165808Z_gateway_7666d32`
