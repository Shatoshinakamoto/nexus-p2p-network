# 2026-12-26_143933Z_nodes_8aa3518 — Node, client, desktop and web suites: sections B to E of the fault list

- **Date (UTC) / duration:** 2026-12-26T14:39:33Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 8aa351832b78115879f41c089905052c3a33faf0 / claude/project-thread-asvsel
- **Area / components under test:** nodes (unit test)
- **Machine:** cloud container

## What was tested and why

The nodes in five languages, the clients, the desktop app and core, the web app and the decentralized packages.

## How it was run

Go node with -race; pytest; cargo test; npm test, type check, lint and build; ctest. The counts are the Go node's; the logs hold the others.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All suites pass on this commit.

passed 1860, failed 0, skipped 17.

## Failures and analysis

The first run of the Python node had one failure: its copy of extract.mjs differed from the Go node's by a corrected comment. Copy and pin were brought in line and the file was run again (17 passed). The first web, desktop, directory and protocol runs used linked package folders, which their build tools refuse; they passed with their own installed packages.

## Verdict: pass

All passed after the repair of the copied file.

## How to reproduce

Run each suite as in .github/workflows/ci-cd.yml.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/conf.log`: log of the run
- `logs/cpp.log`: log of the run
- `logs/dcore.log`: log of the run
- `logs/desk.log`: log of the run
- `logs/dir.log`: log of the run
- `logs/dweb.log`: log of the run
- `logs/gwcore.log`: log of the run
- `logs/proto.log`: log of the run
- `logs/pyclient.log`: log of the run
- `logs/pynode.log`: log of the run
- `logs/pynode2.log`: log of the run
- `logs/rust.log`: log of the run
- `logs/tsclient.log`: log of the run
- `logs/tsnode.log`: log of the run
- `logs/web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/node-go-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143933Z_nodes_8aa3518`
