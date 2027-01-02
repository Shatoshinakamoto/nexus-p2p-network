# 2026-12-27_012444Z_network_0000000 — PR 823: Gateways, Nodes and Clients packages on Windows

- **Date (UTC) / duration:** 2026-12-27T01:24:44Z / not recorded
- **Requested by / task or thread:** Full PC test pass
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** network (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network PR 823. PR 823: Gateways, Nodes and Clients packages on Windows

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB, normal user, files on A:. go vet and go test in each repository, then the failures alone.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateways 2269/0/36, Nodes 1197/2/68, Clients 31/0/1.

passed 3497, failed 2, skipped 105.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

TestStoreTwoProcesses and TestBrowseOutcomes fail under load; both pass alone. The commit is not recorded here.

## How to reproduce

Check out commit `0000000` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/n13-P2P-AI-Clients.txt`: log of the run
- `logs/n13-P2P-AI-Nodes.txt`: log of the run
- `logs/n13.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012444Z_network_0000000`
