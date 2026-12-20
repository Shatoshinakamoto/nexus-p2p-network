# 2026-12-20_033832Z_ci-local-nxdb5840_4949ac6 — Local CI replay of NXDB-58.40 merged with main (45a7fe00)

- **Date (UTC) / duration:** 2026-12-20T03:38:32Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** 4949ac61f31cde4fe22e7fad69fc38acad395893 / claude/project-thread-qfx7ch
- **Area / components under test:** ci-local-nxdb5840 (integration test)
- **Machine:** cloud container

## What was tested and why

Replay of the ci-cd test-all gate inputs on the NXDB-58.40 branch after merging main (#746) into it, before pushing the merge.

## How it was run

go1.27.5 gofmt on 3 modules; go vet + go test -json for gateways, nodes, clients; node pytest with junit; PRC-E-09 gate (linux and windows platform views); gitleaks origin/main..HEAD; gate unit tests; bash -n; check_api_docs. Run in two parts because the container restarted after the Go steps.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gofmt clean; Go rc=0 x3; pytest 1082 passed 8 skipped; Linux gate PASSED 1061 patterns; Windows view lists the 46 [windows] ids as not found (expected: no Windows reports in Linux); gitleaks no leaks; gate unit tests 31 OK; API docs 505 routes 0 missing.

passed 1082, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

bash the replay script in artifacts/ from a checkout of the commit under test

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/qfx-replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qfx-gate.log`: log of the run
- `logs/qfx-go.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_033832Z_ci-local-nxdb5840_4949ac6`
