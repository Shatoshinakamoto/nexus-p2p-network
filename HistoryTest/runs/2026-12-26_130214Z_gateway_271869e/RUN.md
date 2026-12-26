# 2026-12-26_130214Z_gateway_271869e — The gateway's Windows build under Wine, with main of 2026-12-26 merged in (pull request 773)

- **Date (UTC) / duration:** 2026-12-26T13:02:14Z / 134.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 271869ed1 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

The Windows build of the gateway tests and of the packages this change touches. GitHub's windows-latest job for commit 276a52e08 (CI run 51073537715, 2026-12-22) had 35 failed tests in internal/gateway; the names are in artifacts/ci-failed-tests.txt. Also the node's benchprov package, whose configuration test could not pass on Windows before.

## How it was run

artifacts/record_wine.sh: test programs built with GOOS=windows and run with Wine 9.0 (64 bit) in the cloud container; internal/gateway in four parts at the same time. Wine is not Windows; GitHub's windows-latest job is the real check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1872, failed 14, skipped 54; duration 134.0 s.

## Failures and analysis

Fourteen tests fail because of Wine, not because of the gateway. TestBenchSwarmToken, TestBenchSwarmExportAndImport, TestBenchSwarmFailures, TestBenchSwarmWitness, TestBenchSwarmAcceptJobs, TestAccountsFeedConfig, TestAccountsFeedEndToEnd, TestAccountsFeedStaleOff and TestCommonsDeleteAndPersistence need owner-only files, and Wine reports every file as readable by Everyone. TestCoordFileFailsClosed needs a symbolic link, and Wine reports success without making one. TestLANDiscoveryServesTheAdvertAndAnswers, TestNodeDialJudgesTheConnectedAddress, TestOfferModeHubLinkGoesToPublicAddressesOnly and TestRegisteredNodeCannotAimTheGatewayInside open a UDP socket, which needs a control call that Wine does not have (error 10045). All fourteen exist on main as well, where GitHub's windows-latest job passed with them on 2026-12-26 (CI run 51941691355).

## Verdict: partial

33 of the 35 tests that were red on windows-latest pass here; the other two and twelve more cannot pass under Wine.

## How to reproduce

Wine 9.0 with its own prefix (WINEPREFIX) and Go 1.27.5; from the repository root: bash HistoryTest/runs/<this run>/artifacts/record_wine.sh.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/ci-failed-tests.txt`: other evidence
- `artifacts/record_wine.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/both.wine.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130214Z_gateway_271869e`
