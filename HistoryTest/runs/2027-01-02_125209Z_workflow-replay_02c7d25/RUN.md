# 2027-01-02_125209Z_workflow-replay_02c7d25 — Local replay of the GitHub workflow after merging main

- **Date (UTC) / duration:** 2027-01-02T12:52:09Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 02c7d25c2 / PR 823
- **Area / components under test:** workflow-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Every workflow job that can run without Docker, Windows or several machines, on the merged branch before the merge of PR 823.

## How it was run

Jobs run as shell scripts mirroring ci-cd.yml; Node 22 here (GitHub uses 26).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

11 of 12 jobs passed. go-race-Nodes failed once in TestResidentStartFailures (an existing race, fixed afterwards). The scripts job failed only because of ignored files in the working checkout and passed in a clean checkout (scripts2.log).

passed 11, failed 1, skipped not counted.

## Failures and analysis

go-race-Nodes: head stderr read before the process was reaped (product fault in resident.go).

## Verdict: partial

One job failed; its fix is verified in the following runs.

## How to reproduce

Check out commit `02c7d25c2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/replay/apt.log`: log of the run
- `logs/replay/deps.log`: log of the run
- `logs/replay/desktop.log`: log of the run
- `logs/replay/gitleaks.log`: log of the run
- `logs/replay/go-race-Clients.log`: log of the run
- `logs/replay/go-race-Gateways.log`: log of the run
- `logs/replay/go-race-Nodes.log`: log of the run
- `logs/replay/protocol.log`: log of the run
- `logs/replay/result.txt`: log of the run
- `logs/replay/rust.log`: log of the run
- `logs/replay/sast.log`: log of the run
- `logs/replay/scripts.log`: log of the run
- `logs/replay/scripts2.log`: log of the run
- `logs/replay/test-all.log`: log of the run
- `logs/replay/web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125209Z_workflow-replay_02c7d25`
