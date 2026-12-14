# 2026-12-12_200619Z_labartex_82c353e — ARTEX lab engine increment 5: cloud checks (process-grace, broker-gate, fail-closed startup)

- **Date (UTC) / duration:** 2026-12-12T20:06:19Z / 13.4 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 82c353e2678c3ae94dcbf84bfb1ac161a710ee91 / 720
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Verify increment-5 fixes for the 3 faults the PC mode-A run found: ARTEX/Postgres outlive the task budget by a grace so findings export; the bridge serializes concurrent broker calls with a bounded queue; a startup failure writes an incomplete report. Cloud static/unit evidence only; the live finding-lands-in-report run is a separate PC step.

## How it was run

Live: go test ./internal/labartex ./internal/lab ./internal/sandbox. Attached logs (commit 82c353e2): go vet, cross-OS build, check-dockerfile-pins.py, compose-hardening-check.py --placeholders --profile offline-lab-artex.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

go test 3 packages ok (new bridge-gate + fail-closed tests); go vet rc=0; cross-OS build OK; dockerfile pins 42/0; compose hardening 45 passed 0 failed.

passed 52, failed 0, skipped 0; exit code 0; duration 13.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_200619Z_labartex_82c353e`
