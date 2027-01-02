# 2027-01-02_125748Z_ci-checks_b75693d — Light CI checks beside engine main, with p2pwitness

- **Date (UTC) / duration:** 2027-01-02T12:57:48Z / 4.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** b75693d24b8fa0d01a90ef00b2e7b2e76c111269 / not recorded
- **Area / components under test:** ci-checks (other test)
- **Machine:** cloud container

## What was tested and why

Scripts, API pages, licence mirrors, profile contract, setup bundle and a secret scan of this branch. Repeats the two failed runs of today: the first found two client calls that the page check took for routes, the second compared with an engine checkout whose two new LTX licences are not on main yet.

## How it was run

Same commands as in .github/workflows/ci-cd.yml, in a second checkout of the same commit that stands beside the files of engine main 73e5b939a

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 69, failed 0, skipped 1 (tests); exit code 0; duration 4.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b75693d24b8f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125748Z_ci-checks_b75693d`
