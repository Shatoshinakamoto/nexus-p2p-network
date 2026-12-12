# 2026-12-12_160118Z_labreplica-fuzz_5ca5db5 — FuzzLoad for 60 s: any HAR input loads safely or fails cleanly

- **Date (UTC) / duration:** 2026-12-12T16:01:18Z / 61.5 s
- **Requested by / task or thread:** tool-integrations thread, build batch B5 part 1
- **Commit / branch / PR:** 5ca5db5fdfb1e6c0bd41dcb0ea4cc01a2817b54f / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** labreplica-fuzz (unit test)
- **Machine:** cloud container

## What was tested and why

Go native fuzzing of labreplica.Load: for any input, either an error, or a capture whose origins are valid hosts, whose paths and methods are clean, whose replayed headers are allow-listed without CR/LF/NUL, and whose Set-Cookie values are REDACTED.

## How it was run

go test -run '^$' -fuzz FuzzLoad -fuzztime 60s ./internal/labreplica/ in P2P-AI-Nodes/Go (seed: the unit-test HAR and a minimal cookie HAR).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 61.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -run '^$' -fuzz FuzzLoad -fuzztime 60s ./internal/labreplica/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_160118Z_labreplica-fuzz_5ca5db5`
