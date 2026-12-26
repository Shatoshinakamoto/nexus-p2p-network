# 2026-12-26_142133Z_sandbox-windows_ad3b94a — Windows job runner after the job-variable fix: Go and Rust halves, long paths, refusals (PC)

- **Date (UTC) / duration:** 2026-12-26T14:21:33Z / not recorded
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** ad3b94ace / not recorded
- **Area / components under test:** sandbox-windows (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

The fix 03f584f51 changed how a job's variables reach the Codex helper. Wine is not Windows, so the owner's PC had to confirm it.

## How it was run

Written steps for a normal user, every file on the test drive. The log is the coordinator's report; the raw console output was not handed over.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go 53 passed, 3 allowed skips; Rust 27 passed; release build ok; long path setting works; refusals as specified. A job inside a finished elevated set-up (part 6) was not run.

passed 80, failed 0, skipped 3.

## Failures and analysis

None recorded.

## Verdict: pass

Every part that was run gave the expected result.

## How to reproduce

In P2P-AI-Nodes/Go: go test ./internal/sandbox/... ./cmd/p2psandbox ; in P2P-AI-Nodes/winbox-codex: cargo test --locked and cargo build --locked --release --bins, on Windows

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142133Z_sandbox-windows_ad3b94a`
