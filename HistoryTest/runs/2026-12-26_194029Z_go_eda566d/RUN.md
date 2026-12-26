# 2026-12-26_194029Z_go_eda566d — PR 821 after the second merge of main: gateway, nodes and clients with the race detector

- **Date (UTC) / duration:** 2026-12-26T19:40:29Z / not recorded
- **Requested by / task or thread:** Support security audits for any project
- **Commit / branch / PR:** eda566dd32c1ae64d67b4160146c6631aaf75e32 / 821
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

The second merge of main of 2026-12-26 into the pull request, tested before it is pushed.

## How it was run

go vet and go test -race of the three Go modules; the script checks for API routes, licences, volunteer options, SAST gate, recorder and setup list; gitleaks on origin/main..HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All packages with tests pass: gateway module, 41 node packages, 2 client packages. Script checks pass. gitleaks: no leaks. Not run: Windows, containers, C++; GitHub runs those.

passed not counted, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `eda566dd32c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net-cl.log`: log of the run
- `logs/net-gw.log`: log of the run
- `logs/net-gw2.log`: log of the run
- `logs/net-no.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_194029Z_go_eda566d`
