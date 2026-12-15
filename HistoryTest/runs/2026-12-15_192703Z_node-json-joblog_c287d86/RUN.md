# 2026-12-15_192703Z_node-json-joblog_c287d86 — PRC-H-02 structured JSON job-log fields in TypeScript, Rust and C++ nodes

- **Date (UTC) / duration:** 2026-12-15T19:27:03Z / not recorded
- **Requested by / task or thread:** PRC-H-02
- **Commit / branch / PR:** c287d86db / not recorded
- **Area / components under test:** node-json-joblog (unit test)
- **Machine:** CI runner

## What was tested and why

PRC-H-02 (BUILD): full JSON job-log fields (event_id, peer_id, job_id, stage_id, model_digest, gateway_request_id, duration_ms, *_ns, tokens) in the TypeScript, Rust and C++ nodes, matching Go/Python.

## How it was run

Built each node (npx tsc -p . / cargo test / ninja) and ran its job-log tests: TS node --test dist/test/joblog.test.js (4 tests incl. the real-run structured-JSON test), Rust cargo test --test joblog (3 incl. structured_job_log_fields_in_json_mode), C++ ./p2pnode_tests.exe (157 incl. joblog_structured_fields_in_json_mode and the unchanged job_log_vectors_and_lines).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

TS 4/4 pass (incl. structured job log fields in JSON mode); Rust joblog 3/3 pass (incl. structured_job_log_fields_in_json_mode); C++ 157/157 pass (incl. joblog_structured_fields_in_json_mode and job_log_vectors_and_lines). Text mode and shared vectors unchanged.

passed 31, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd P2P-AI-Nodes/TypeScript && npx tsc -p . && node --test dist/test/joblog.test.js; cd ../Rust && cargo test --offline --test joblog; cd ../CPP/build && ./p2pnode_tests.exe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-15_192703Z_node-json-joblog_c287d86`
