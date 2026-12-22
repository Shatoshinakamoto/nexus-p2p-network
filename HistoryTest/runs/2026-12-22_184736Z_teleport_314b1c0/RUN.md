# 2026-12-22_184736Z_teleport_314b1c0 — Teleport (SHP-N7), follow-up for other versions of git and for Windows: CI replay (Go, Python, scripts, DCO, SAST) and t

- **Date (UTC) / duration:** 2026-12-22T18:47:36Z / 1506.4 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud), SHP-N7
- **Commit / branch / PR:** 314b1c04402cf0d90c2f725f3f41ce25394b90f7 / not recorded
- **Area / components under test:** teleport (integration test)
- **Machine:** cloud container

## What was tested and why

After the first push: the tests were made independent of what Git for Windows sets, of the right to make links and of the version of git; git 2.55 says in other words that an object is too large; the end of a run tries again when another program has a file open (Windows); the new repository names its kind of ids; the person's list of ignored files is looked for where git looks. Everything of the row was tested again. A git checkout with unpushed commits and uncommitted changes moves to another machine of the same fleet (p2pnode --teleport-op), through a port forward or as a signed file. The tests cover the whole way with the real programs through a relay whose operator writes down every byte (nothing of the workspace may appear there), a relay that changes or cuts bytes, a removed machine, forged and altered descriptions, bundles with other refs or commits, names that lead out of the folder, huge sizes and memory bombs, packs that are used twice, several programs on one log, the secret scan, and what happens to the old copy. The run replays the workflow's go, python and scripts jobs (steps without Docker and PowerShell), govulncheck, DCO, gitleaks over the new commits and the sast job, then repeats the row's tests with the race detector and fuzzes the three readers of foreign data.

## How it was run

artifacts/replay.sh with artifacts/own-n7.sh as its last block: Go 1.27.5 for P2P-AI-Nodes/Go, P2P-AI-Gateways/Go and P2P-AI-Clients/Go; Python 3.12 with requirements.txt for the two Python projects; bandit 1.9.4, gosec v2.31.0, semgrep 1.184.0 and scripts/sast_gate.py; gitleaks 8.30.1; git 2.43.0, and the row's tests once more with git 2.34.1 and 2.55.0 (Ubuntu's own packages, checked with its archive key, unpacked and not installed). Loopback only, throw-away keys and checkouts. Not replayed: the C++, Rust, TypeScript, web, Docker and image jobs, because the change touches Go and docs. Windows and macOS: cross-compiled and vetted only, nothing was run there.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 14 (packages); exit code 0; duration 1506.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `314b1c04402c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/own-n7.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184736Z_teleport_314b1c0`
