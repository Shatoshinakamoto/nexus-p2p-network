# 2026-12-19_214829Z_gateway_806f9df — #746 re-merge of green main (69cefdc4): dual-receipt/shared-vector pass vs LF'd vector; gofmt 1.27.5 clean

- **Date (UTC) / duration:** 2026-12-19T21:48:29Z / 3.4 s
- **Requested by / task or thread:** audit-roadmaps-thread
- **Commit / branch / PR:** 806f9df158fb028a8774c853d457844e6d90d2bb (plus uncommitted changes) / 746
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

After merging main's CI fixes (69cefdc4: LF gateway vectors, 1.27.5 gofmt of proxy_test.go, skip-gate platform tags, Pillow), confirm the dual-receipt/shared-vector tests still pass against the LF-normalized vector and that both Go modules are gofmt-clean under the CI toolchain.

## How it was run

go build + go test -race on dual-receipt/shared-vector/UACL cases in internal/gateway; gofmt (go1.27.5 binary) over P2P-AI-Nodes/Go and P2P-AI-Gateways/Go; embodiedpack build+tests (go1.27.5).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All pass; both modules gofmt-clean under go1.27.5; dual-receipt-vector.json is LF-only.

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 3.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `806f9df158fb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_214829Z_gateway_806f9df`
