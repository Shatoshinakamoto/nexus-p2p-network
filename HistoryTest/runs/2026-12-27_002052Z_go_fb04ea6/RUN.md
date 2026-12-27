# 2026-12-27_002052Z_go_fb04ea6 — PR 821 after the third merge of main: gateway, nodes and clients with the race detector

- **Date (UTC) / duration:** 2026-12-27T00:20:52Z / not recorded
- **Requested by / task or thread:** Support security audits for any project
- **Commit / branch / PR:** fb04ea64461855b258c40ac38a267e04cfb7fe57 / 821
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

Main moved and conflicted with the lab scanner; the two changes were combined. Tested before pushing.

## How it was run

go vet and go test -race of the three Go modules; script checks; gitleaks on origin/main..HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All packages with tests pass. Script checks pass. gitleaks: no leaks. Not run: Windows, containers, C++; GitHub runs those.

passed not counted, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `fb04ea644618` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net-cl.log`: log of the run
- `logs/net-gw.log`: log of the run
- `logs/net-no.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_002052Z_go_fb04ea6`
