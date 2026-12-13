# 2026-12-13_111301Z_connectors-live_87ae754 — PC live: GitHub connector sign-in, tools and disconnect

- **Date (UTC) / duration:** 2026-12-13T11:13:01Z / not recorded
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 87ae75495 / claude/project-thread-3srx2a
- **Area / components under test:** connectors-live (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

ADR-058 connectors against the real GitHub: OAuth sign-in with the owner's own OAuth app, the live remote MCP server's tool list, and disconnect.

## How it was run

Go gateway on loopback with GATEWAY_CONNECTORS=all, deploy/connectors/github.example.json with a real client id and an owner-only secret file, a key file, a store file and the loopback callback. The master chat app (nexus-p2p-private 2ab66fe, VITE_MASTER_CHAT=on) in the owner's desktop Chrome, privacy lock off. The owner clicked Connect, approved on github.com, opened the tool list and clicked Disconnect. State was read through the gateway API.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1) connect answered 200 with PKCE S256, resource and scopes repo read:org. 2) The callback answered 200 and the owner confirmed the sign-in. 3) GET /v1/connectors: github connected, read_only true. 4) GET /v1/connectors/github/tools: 12 of 12 allow-listed tools, all marked read. 5) No readable GitHub token in the store file or the gateway log; the client secret is not in the log. 6) Disconnect answered 200; afterwards not_connected, tools 409 connector_not_connected, store file without records.

passed 6, failed 0, skipped not counted.

## Failures and analysis

None blocking. Cosmetic: the scopes are reported as one item, 'read:org,repo', because GitHub separates them with a comma and the gateway does not split them.

## Verdict: pass

Sign-in, live tool list and disconnect all worked.

## How to reproduce

Check out commit `87ae75495` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/evid.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_111301Z_connectors-live_87ae754`
