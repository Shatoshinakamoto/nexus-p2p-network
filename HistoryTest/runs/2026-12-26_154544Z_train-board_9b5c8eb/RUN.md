# 2026-12-26_154544Z_train-board_9b5c8eb — Training board end to end with a real model: job, choice, sealed data, training, own check, credits, ledger exchange

- **Date (UTC) / duration:** 2026-12-26T15:45:44Z / 465.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 9b5c8ebd1b67270796ab3ef2cfdbb9294d16b080 / not recorded
- **Area / components under test:** train-board (e2e test)
- **Machine:** cloud container

## What was tested and why

One gateway with the training board, two provider machines and one requester, all with the built programs of this repository and of nexus-engine e692ed2e (crates of the LoRA service unchanged since, apart from one test; nexus-engine pull request 598).

## How it was run

Qwen2.5-0.5B-Instruct Q4_K_M; 160 GSM8K training rows (24 held out for the provider), 24 rows of the requester's own, 40 steps, learning rate 0.0002, rank 8; loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 465.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9b5c8ebd1b67` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_154544Z_train-board_9b5c8eb`
