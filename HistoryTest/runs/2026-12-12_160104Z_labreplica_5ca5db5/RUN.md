# 2026-12-12_160104Z_labreplica_5ca5db5 — Recorded-capture replica unit tests, CLI tests and the existing lab packages

- **Date (UTC) / duration:** 2026-12-12T16:01:04Z / 14.1 s
- **Requested by / task or thread:** tool-integrations thread, build batch B5 part 1
- **Commit / branch / PR:** 5ca5db5fdfb1e6c0bd41dcb0ea4cc01a2817b54f / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** labreplica (unit test)
- **Machine:** cloud container

## What was tested and why

internal/labreplica (HAR loader + loopback replay server: origin choice, credential dropping, cookie redaction, header-injection filtering, limits, matching, sequences, loopback-only listening, summary without values) and cmd/p2plab (replica flags, symlink refusal, summary, serve then stop at --max-wall-s), plus internal/lab and internal/sandbox to confirm nothing else changed.

## How it was run

go vet and go test -count=1 for ./internal/labreplica/ ./cmd/p2plab/ ./internal/lab/ ./internal/sandbox/ in P2P-AI-Nodes/Go on the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 76, failed 0, skipped 5 (tests); exit code 0; duration 14.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 -v ./internal/labreplica/ ./cmd/p2plab/ ./internal/lab/ ./internal/sandbox/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_160104Z_labreplica_5ca5db5`
