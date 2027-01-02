# 2027-01-02_164741Z_ci_fc786c0 — Joint merge: scripts/test-all on Linux

- **Date (UTC) / duration:** 2027-01-02T16:47:41Z / 788.9 s
- **Requested by / task or thread:** Merge ready pull requests thread
- **Commit / branch / PR:** fc786c07aaf93f6595a95aac5ce536d6cae0ff0c / PR 891
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Whole component test suite on the joint branch.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 788.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fc786c07aaf9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_164741Z_ci_fc786c0`
