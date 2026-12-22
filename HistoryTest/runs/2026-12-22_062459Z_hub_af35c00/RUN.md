# 2026-12-22_062459Z_hub_af35c00 — CSH-14/25 hub votes: sharepkg vote vectors + hub tests under -race, gofmt, API docs

- **Date (UTC) / duration:** 2026-12-22T06:24:59Z / 32.4 s
- **Requested by / task or thread:** Plan decentralized community sharing hub (CSH-14, CSH-25)
- **Commit / branch / PR:** af35c00b2b70db105188d8632a186a42e20a4e58 / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

Go vote reader (Rust-signed Ed25519 and hybrid vectors, tamper, replay across formats, field rules, tally) and gateway POST /v1/hub/votes, GET /v1/hub/listings/{cid}/votes (publisher refused, newer-only, rate limit, restart re-verify, delete drops votes).

## How it was run

bash /tmp/csh14v.sh from the repo root. The full go test -race ./... of P2P-AI-Gateways/Go passed before the commit (gateway 266 s) and again after the rebase onto 15563c1d (269 s).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 0, skipped 0 (tests); exit code 0; duration 32.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the script from the repo root on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_062459Z_hub_af35c00`
