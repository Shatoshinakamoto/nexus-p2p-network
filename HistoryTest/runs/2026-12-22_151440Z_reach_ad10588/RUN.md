# 2026-12-22_151440Z_reach_ad10588 — Post-quantum key exchange between two machines (SHP-N3): CI replay (Go, Python, scripts, DCO, SAST) and the row's own ch

- **Date (UTC) / duration:** 2026-12-22T15:14:40Z / 1119.3 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud), SHP-N3
- **Commit / branch / PR:** ad105888a919b8f79fb6319c92fe60ab75320152 / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

The key exchange of every session between two machines is set in one place, named in logs, lists and the node's status, and required on request (--require-post-quantum on). Tests with a relay that records every byte look for a known text on the plain relay, the allow-list relay and a port forward; a relay that rewrites the hello must get no session. The run replays the workflow's go, python and scripts jobs (steps without Docker and PowerShell), govulncheck, DCO, gitleaks over the new commits and the sast job, then repeats the row's tests with the race detector, fuzzes the hello parser for a minute and measures which key exchange the Python node gets with OpenSSL 3.5 and 3.0.

## How it was run

artifacts/replay.sh with artifacts/own-n3.sh as its last block: Go 1.27.5 for P2P-AI-Nodes/Go, P2P-AI-Gateways/Go and P2P-AI-Clients/Go; Python 3.12 with requirements.txt for the two Python projects; bandit 1.9.4, gosec v2.30.0, semgrep 1.184.0 and scripts/sast_gate.py; gitleaks 8.30.1. The Python measurement uses the real Go relay and gateway agent on loopback, once with a Python on OpenSSL 3.5.9 (aioquic 1.9.2, cryptography 50.0.2) and once with one on OpenSSL 3.0.13. Loopback only, throw-away keys. Not replayed: the C++, Rust, TypeScript, web, Docker and image jobs, because the change touches Go, one Python file and docs. Windows and macOS: cross-compiled and vetted only, nothing was run there.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 2, skipped 0 (tests); exit code 1; duration 1119.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `ad105888a919` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/own-n3.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151440Z_reach_ad10588`
