# 2026-12-12_192420Z_gateway_4dcc5c6 — Gateway: /v1/labs approve_tools, GATEWAY_OFFLINE_LAB_APPROVABLE, attested approvals (whole package)

- **Date (UTC) / duration:** 2026-12-12T19:24:20Z / 167.9 s
- **Requested by / task or thread:** tool-integrations thread, B5 part 2
- **Commit / branch / PR:** 4dcc5c6cc7473a84793c1e0147f6eb7fbe6cf75e (plus uncommitted changes) / PR 725
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

go vet + go test of the whole gateway package at the B5 part 2 commit. New tests: TestParseLabApprovals (deny by default, operator allow-list, 'all', malformed/repeated/oversize lists, 403 lab_tool_not_approvable), TestOfflineLabApprovableConfig (validRunConfig limits), TestVerifyLabAttestationApprovals (a signed attestation whose approved_tools differ from the request is refused, equal lists pass). Existing lab tests updated for the new verifier argument; TestConfigSchemaMatchesConfig covers the new admin row.

## How it was run

Go 1.27.4, cloud container, no network use by the tests.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1600, failed 0, skipped 14 (tests); exit code 0; duration 167.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go vet ./internal/gateway/ && go test -count=1 -v ./internal/gateway/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192420Z_gateway_4dcc5c6`
