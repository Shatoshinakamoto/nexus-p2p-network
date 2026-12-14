# 2026-12-12_193943Z_labartex_1cefc4f — ARTEX lab engine increment 4: cloud checks (fail-closed reports + mode-A DB hardening)

- **Date (UTC) / duration:** 2026-12-12T19:39:43Z / 13.3 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 1cefc4fc771d867fb07cddf6634668a7e7ff583b / 720
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Verify increment-4 code fixes for the faults the first PC mode-A run found: DB forced 0700 + scram password auth + UTF-8 (the mode-A self-test blocker), fail-closed incomplete reports (md banner + SARIF executionSuccessful + driver always returns a report + exit non-zero), JSON tool-call history, shell source goal. Cloud static/unit evidence only; the live mode-A end-to-end is a separate PC run and is NOT claimed working here.

## How it was run

Live: go test ./internal/labartex ./internal/lab ./internal/sandbox. Attached logs from the same commit (1cefc4fc): go vet, cross-OS build (linux/windows/darwin), check-dockerfile-pins.py, compose-hardening-check.py --placeholders --profile offline-lab-artex.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

go test 3 packages ok; go vet rc=0; cross-OS build OK; dockerfile pins 42/0; compose hardening 45 passed 0 failed. New tests: fail-closed report rendering, password DSN, JSON tool-call history, shell source goal.

passed 48, failed 0, skipped 0; exit code 0; duration 13.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/labartex ./internal/lab ./internal/sandbox; cross-OS build; cd .. && python3 -I scripts/check-dockerfile-pins.py; python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/volunteer/compose.yml -f deploy/volunteer/compose.lab.yml --profile offline-lab-artex

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gobuild.log`: log of the run
- `logs/gotest.log`: log of the run
- `logs/govet.log`: log of the run
- `logs/hardening.log`: log of the run
- `logs/output.log`: log of the run
- `logs/pins.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_193943Z_labartex_1cefc4f`
