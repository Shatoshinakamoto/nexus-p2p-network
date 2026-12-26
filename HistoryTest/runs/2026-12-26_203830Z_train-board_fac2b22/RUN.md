# 2026-12-26_203830Z_train-board_fac2b22 — Training board: one provider trains two jobs with one data key

- **Date (UTC) / duration:** 2026-12-26T20:38:30Z / 372.0 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** fac2b229eaaba2ba9034cfb9bbb02b94c5e37212 (plus uncommitted changes) / not recorded
- **Area / components under test:** train-board (e2e test)
- **Machine:** cloud container

## What was tested and why

The repair of pull request 834 with real trainings: the same provider claims, trains and is paid for two jobs, both under the data key it signed once.

## How it was run

Real gateway and p2pai of this branch (built at 1cbd66a, the Go code did not change since), nexus-engine programs built 2026-12-26 14:29 UTC (nexus-runtime SHA-256 ec0e9d502d615d3a...), Qwen2.5-0.5B-Instruct Q4_K_M. Small on purpose to fit the memory of the machine: 60 rows, 8 held out, 8 own check rows, 20 steps per job.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

without its switch the gateway has no board; two providers signed their offers; another account cannot post one of them; both claimed the job, the requester's program chose one; 500 credits are held; a second job finds the same two providers with the same data keys; the sealed data is there for the chosen provider only, and no row is readable on the board; trained in 2.3 min; after a restart of the gateway: adapter fetched and accepted on 8 own rows, loss 0.9648 -> 0.6617; 200 credits went to the provider as pending, the rest went back, nothing was made; the same provider served the second job with the same data key: trained, accepted, paid; switching a provider off takes its offer from the board; a third machine fetched the distillation ledger and verified it; PASS: train_board_e2e; exit 0;

passed 1, failed 0, skipped not counted; duration 372.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `fac2b229eaab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203830Z_train-board_fac2b22`
