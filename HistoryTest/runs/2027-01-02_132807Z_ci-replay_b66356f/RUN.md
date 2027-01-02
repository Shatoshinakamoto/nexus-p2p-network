# 2027-01-02_132807Z_ci-replay_b66356f — Local replay of the CI workflow after merging main

- **Date (UTC) / duration:** 2027-01-02T13:28:07Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b66356f0d / 841
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Every Linux job of ci-cd.yml on the benchmark scoring branch after merging main 3c489751c

## How it was run

replay_ci.py in a detached worktree; security-scans and secret-scan repeated in a fresh full (unshallowed) worktree; the branch merged with PR 884 was type-checked and its view tests run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

go, test-all (Linux), scripts, protocol, typescript, web, rust, desktop, cpp, sast, security-scans and secret-scan pass. With PR 884 merged in: tsc clean, 84 view tests pass.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Environment only: gofmt step used the machine's older gofmt (gofmt 1.27.5 reports nothing); pip could not replace Debian's own pip (the tests then ran and passed); first pass of two scans saw build folders of earlier jobs and a shallow clone. Windows steps not run here.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b66356f0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/steps.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_132807Z_ci-replay_b66356f`
