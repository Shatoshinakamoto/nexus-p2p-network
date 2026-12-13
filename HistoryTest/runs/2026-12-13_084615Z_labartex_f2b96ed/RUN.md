# 2026-12-13_084615Z_labartex_f2b96ed — ARTEX report honesty + container-path e2e gate (cloud)

- **Date (UTC) / duration:** 2026-12-13T08:46:15Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f2b96ed1ff75c1586fd68cb558d2b39a81933307 (plus uncommitted changes) / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

After the 4th PC run proved the container path works but the local models can't drive ARTEX to a finding: stop ARTEX reports claiming 'Files scanned: 0' (not applicable to an agent-driven engine), and add --gate container-path to the e2e so ARTEX can be merged experimental/off-by-default on the proven path without claiming the model found anything. Cloud unit/build/hardening only.

## How it was run

Representative command captured: internal/lab + internal/labartex tests (incl. new TestArtexReportOmitsFilesScanned). Also: go vet; GOOS=windows/darwin build; compose-hardening --profile offline-lab-artex; py_compile -I on the e2e script.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lab ok (new files-scanned omission test), labartex ok, p2psandbox ok; vet clean; cross-OS build clean; compose-hardening 45/0; py_compile -I clean.

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go test ./internal/lab ./internal/labartex

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_084615Z_labartex_f2b96ed`
