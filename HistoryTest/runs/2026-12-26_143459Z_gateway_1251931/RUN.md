# 2026-12-26_143459Z_gateway_1251931 — Exact money, run-to-run spread, node quantities and the network status report (OMS-N1 to N4)

- **Date (UTC) / duration:** 2026-12-26T14:34:59Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 1251931fe88b4fd04d17d502807bd2b0b08a3c82 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Everything in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go with the race detector after merging main, a 10 s fuzz run of the quantity parser, and the 11 tests of scripts/network_status.py.

## How it was run

Go 1.27.5: gofmt, go vet (Linux and Windows), go build, go test -race -v ./... in both modules, FuzzParse for 10 s, python3 -I scripts/test_network_status.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateway 2184 top-level tests passed and 20 skipped; nodes 1173 passed and 17 skipped; status report 11 passed. No failures.

passed 3368, failed 0, skipped 37.

## Failures and analysis

None in this run. An earlier run before the merge failed in TestDirectPathsRefuseClassical/TURN/dialer_requires. That package (internal/reach) is identical to main and does not use the changed code. Alone it passed 3 of 3; under CPU load 3 of 60 runs failed, so it is an unsteady test on main.

## Verdict: pass

Every check of this run passed.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...; cd P2P-AI-Nodes/Go && go test -race ./...; python3 -I scripts/test_network_status.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net-gw.log`: log of the run
- `logs/net-node.log`: log of the run
- `logs/netcheck2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143459Z_gateway_1251931`
