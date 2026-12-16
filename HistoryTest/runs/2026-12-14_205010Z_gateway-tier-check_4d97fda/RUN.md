# 2026-12-14_205010Z_gateway-tier-check_4d97fda — PRC-H-05 tier prompt check: retry once + content coverage

- **Date (UTC) / duration:** 2026-12-14T20:50:10Z / not recorded
- **Requested by / task or thread:** PRC-H-05 (BUILD)
- **Commit / branch / PR:** 4d97fdad5 / main (direct commits)
- **Area / components under test:** gateway-tier-check (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Implement PRC-H-05: the Go gateway tier prompt check now re-sends the same lower tier once before the climb stops, and adds a stronger content-word coverage check (the note must carry 0.8 of the prompt's content words once the prompt has 12+ of them, after a closed stop-word list; short prompts keep the keyword rule alone). Verify the new tests and that the full gateway suite is green with the gate.

## How it was run

go test ./internal/gateway/ -run 'TestContentCoverage|TestTierPromptCheck' -v, then go test ./... and go vet ./internal/gateway/, then gofmt on the edited files. mockNode.gateway_test.go gains a per-hit replies sequence so the first tier answer can be drifted and the retry on-topic.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

New tests pass: TestContentCoverage, TestTierPromptCheckRetriesOnce, TestTierPromptCheckRetryStillStops, TestTierPromptCheckShortPromptStillPasses, TestTierPromptCheckBoilerplateIsRefused. Full gateway suite: 21/21 packages ok, 0 FAIL. go vet clean, gofmt clean on all edited files. The 5 new ids pass check_required_tests.py (required-tests.txt now 1107).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./internal/gateway/ -run 'TestContentCoverage|TestTierPromptCheck' -v && go test ./...

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gateway-all.json`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_205010Z_gateway-tier-check_4d97fda`
