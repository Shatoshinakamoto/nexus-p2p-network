# 2026-12-12_182616Z_embodied-hands_b823fc3 — Remote hands relay + provider helper (EMB-43, ENW-2, ENW-6, EMB-47): full gateway suite + node packages

- **Date (UTC) / duration:** 2026-12-12T18:26:16Z / 190.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b823fc3 / not recorded
- **Area / components under test:** embodied-hands (unit test)
- **Machine:** cloud container

## What was tested and why

Full Go gateway suite (incl. new TestHands* relay and e2e tests) and node packages embodiedhands, embodiedscope (incl. master revocation vector), embodiedpack, receiptlog

## How it was run

go test -count=1 in P2P-AI-Gateways/Go ./internal/gateway/ and P2P-AI-Nodes/Go packages, cloud Linux box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 0, skipped 0 (tests); exit code 0; duration 190.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b823fc3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182616Z_embodied-hands_b823fc3`
