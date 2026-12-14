# 2026-12-13_135327Z_labartex-gate-fixes_62c5c90 — ARTEX gate fixes (grantAgentRead group bits, num_ctx, PID-1 reaper, tool allow-list, ask_operator off, file:line, --stri

- **Date (UTC) / duration:** 2026-12-13T13:53:27Z / 3.4 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 62c5c9064d31158fe0031883f777fc84215d0a03 (plus uncommitted changes) / 720
- **Area / components under test:** labartex-gate-fixes (unit test)
- **Machine:** cloud container

## What was tested and why

Six fixes the gpt-oss:20b PC run surfaced plus a comment-stripped fixture upload, so the unmodified branch can meet PR 720's gate. Verifies agent read widening, broker num_ctx config, native tool-name allow-list, ask_operator disable, static file:line extraction.

## How it was run

go test on internal/labartex, internal/node, internal/sandbox, internal/lab, cmd/p2psandbox; go vet ./... + cross-build linux/windows/darwin + compose-hardening offline-lab-artex (45/0) verified separately (vet log attached); bash -n entrypoint + compose YAML load passed; e2e --strip-comments verified against the fixture with ast.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 3.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test ./internal/labartex ./internal/node ./internal/sandbox ./internal/lab ./cmd/p2psandbox

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/go-vet.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_135327Z_labartex-gate-fixes_62c5c90`
