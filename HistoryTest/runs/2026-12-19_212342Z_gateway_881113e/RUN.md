# 2026-12-19_212342Z_gateway_881113e — Post-merge #746: dual-ledger collision resolved to main's verifyDualReceipt; UACL confine + embodiedpack intact

- **Date (UTC) / duration:** 2026-12-19T21:23:42Z / 38.8 s
- **Requested by / task or thread:** audit-roadmaps-thread
- **Commit / branch / PR:** 881113e2cc03ff0431c47a9caf72f3f1012b2d2d / 746
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

After merging origin/main (8de208e0) into #746 and taking main's NSR-35 dual_ledger over the branch's duplicate verifier, confirm the previously-failing dual-ledger route test passes and the UACL persist-path confinement still holds.

## How it was run

go test -race on the dual-ledger + UACL cases in internal/gateway (CI toolchain go1.27.5). Full internal/gateway package passed separately (go test ./internal/gateway, 173s, exit 0); embodiedpack build+tests passed (go test ./embodiedpack); all touched Go files gofmt-clean under go1.27.5.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Targeted -race run below passes; full-package and embodiedpack runs passed as noted.

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 38.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `881113e2cc03` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_212342Z_gateway_881113e`
