# 2026-12-22_051341Z_node-share_99ceb29 — CSH-16 Go node seeding and leases, cross-language with nexus-share

- **Date (UTC) / duration:** 2026-12-22T05:13:41Z / 3.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 99ceb295527d547d17a9aeec33ad4f2dd10cfca8 / not recorded
- **Area / components under test:** node-share (integration test)
- **Machine:** cloud container

## What was tested and why

sharestore + p2pshare unit tests (-race) and a cross-language run: nexus-share pack -> p2pshare import/check/lease with the nexus-share key file -> nexus-share availability accepts the Go lease, nexus-share fetch installs from the Go store byte-identical

## How it was run

NEXUS_SHARE=<nexus-engine target/debug/nexus-share at engine 1b70cebd> bash csh16_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 3.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

build nexus-share in nexus-engine (cargo build -p nexus-share), then NEXUS_SHARE=path bash /tmp/csh16/csh16_check.sh from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/csh16_check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_051341Z_node-share_99ceb29`
