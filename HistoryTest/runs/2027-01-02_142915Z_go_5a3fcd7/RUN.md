# 2027-01-02_142915Z_go_5a3fcd7 — PR 821 after merging main with PR 884: gateway vet and tests, desktop app tests and type check

- **Date (UTC) / duration:** 2027-01-02T14:29:15Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5a3fcd76f75b8b35fdd5e8b0424c440dcf2a8640 / 821
- **Area / components under test:** go (integration test)
- **Machine:** cloud container

## What was tested and why

Fresh merge of main (PR 884) before PR 821 is merged.

## How it was run

go vet and go test of the gateway module; desktop app npm test and npm run check; setup_bundle.py check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 206, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

122 Go packages ok, 84 app tests pass, type check and bundle check exit 0.

## How to reproduce

Check out commit `5a3fcd76f75b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/app.log`: log of the run
- `logs/apptc.log`: log of the run
- `logs/gw.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_142915Z_go_5a3fcd7`
