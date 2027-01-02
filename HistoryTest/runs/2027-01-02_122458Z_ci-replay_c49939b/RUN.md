# 2027-01-02_122458Z_ci-replay_c49939b — Local checks after merging main (through #883) into the workspaces branch

- **Date (UTC) / duration:** 2027-01-02T12:24:58Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c49939b307af33e6940548bf47754c06ac509c9b / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Pull request 822 after merging main

## How it was run

go build (linux+windows), go vet, go test (gateways, nodes); web lint, typecheck, vitest, build, Playwright; SAST gate; gitleaks origin/main..HEAD; ci-cd.yml script and Compose steps; peer_spaces_e2e.py --web

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go tests pass; web 209 unit and 23 browser tests pass; SAST gate PASS 0 new; gitleaks no leaks; script steps 22 of 23 (PowerShell parse not run, no pwsh here); live workspace test 28 of 28

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Parse PowerShell scripts step not runnable without pwsh; this branch changes no .ps1 file

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `c49939b307af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/m822.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122458Z_ci-replay_c49939b`
