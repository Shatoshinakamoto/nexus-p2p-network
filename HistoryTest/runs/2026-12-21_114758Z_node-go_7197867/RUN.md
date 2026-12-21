# 2026-12-21_114758Z_node-go_7197867 — NSR-33b node job attestation: P2P-AI-Nodes Go go test -race (all packages)

- **Date (UTC) / duration:** 2026-12-21T11:47:58Z / 93.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 71978676f8ff3174f2d014bdb195a9521c2499e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Node module after adding job_attest.go: the node signs a paid job's completed event with its identity key when the signed run_inference command carries attest_nonce, lists job_attest_v1, and pins the bytes in testdata/job-attest-vector.json; plus every existing package.

## How it was run

go test -race -count=1 ./... in P2P-AI-Nodes/Go (Go 1.27.5 via GOTOOLCHAIN=auto); change uncommitted on top of HEAD.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 93.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `71978676f8ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_114758Z_node-go_7197867`
