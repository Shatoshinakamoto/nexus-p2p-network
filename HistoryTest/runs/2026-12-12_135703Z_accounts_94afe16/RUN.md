# 2026-12-12_135703Z_accounts_94afe16 — Account service smoke with real binary, now with email verification

- **Date (UTC) / duration:** 2026-12-12T13:57:03Z / 1.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 94afe162d65cf6cb1a8fd32a4611eece9e65ec75 / not recorded
- **Area / components under test:** accounts (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/account_service_smoke.py: the real p2p-accounts binary on loopback, sign-in path plus the new email verification section (start-up refusal, mail folder perms, link GET/POST, Origin check, single use, audit)

## How it was run

python3 scripts/account_service_smoke.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `94afe162d65c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135703Z_accounts_94afe16`
