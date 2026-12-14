# 2026-12-12_190146Z_labartex_215835a — ARTEX lab engine increment 3: cloud checks (vet/test/cross-OS build/pins/hardening)

- **Date (UTC) / duration:** 2026-12-12T19:01:46Z / 13.0 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 215835ac80829a9fb74ba641d540af53f4e57af6 / 720
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Verify ARTEX lab-engine increment 3 (mode A default + dev-only mode B, prompted tool-calling bridge, source-path goal, hardened ARTEX runner compose profile). Cloud static/unit evidence only; ARTEX live mode-A end-to-end is a separate PC run and is NOT claimed working here.

## How it was run

Live: go test -count=1 ./internal/labartex/ ./internal/lab/ ./internal/sandbox/. Attached logs from the same commit (215835ac): gofmt, go vet, cross-OS go build (linux/windows/darwin), check-dockerfile-pins.py, compose-hardening-check.py --placeholders --profile offline-lab-artex.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gofmt clean; go vet rc=0; go test 3 packages ok; cross-OS build OK; dockerfile pins 42 files 0 violations; compose hardening 45 passed 0 failed.

passed 48, failed 0, skipped 0; exit code 0; duration 13.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./internal/labartex/ ./internal/lab/ ./internal/sandbox/; cross-OS build; cd .. && python3 -I scripts/check-dockerfile-pins.py; python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/volunteer/compose.yml -f deploy/volunteer/compose.lab.yml --profile offline-lab-artex

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gobuild.log`: log of the run
- `logs/gofmt.log`: log of the run
- `logs/govet.log`: log of the run
- `logs/hardening.log`: log of the run
- `logs/output.log`: log of the run
- `logs/pins.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_190146Z_labartex_215835a`
