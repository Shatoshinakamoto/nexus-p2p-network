# 2026-12-22_073928Z_reach_e2915ab — SHP-N2 relay dial allow-list: Go node module CI replay (gofmt, vet, race tests, build) + API docs and DCO checks

- **Date (UTC) / duration:** 2026-12-22T07:39:28Z / 122.4 s
- **Requested by / task or thread:** SHP-N2 relay dial allow-list
- **Commit / branch / PR:** e2915ab0b / not recorded
- **Area / components under test:** reach (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the CI Go job for P2P-AI-Nodes/Go after adding the relay's dial allow-list mode (internal/reach/relayallow.go and its tests: allow/deny, indistinguishable offline answer, revocation closing a live session, per-source/per-route/rate/bandwidth/idle caps, bad and replayed proofs, memory-only state, gateway refusing an open relay; p2preach relay/serve/dial/keygen flags end to end), plus check_api_docs.py and check_dco.py.

## How it was run

Go 1.27.5 toolchain (GOTOOLCHAIN=go1.27.5, the toolchain's own gofmt); gofmt -l, go vet ./..., go test -race -count=1 ./..., go build ./... in P2P-AI-Nodes/Go; then python3 scripts/check_api_docs.py and python3 scripts/check_dco.py --range origin/main..HEAD from the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 35, failed 0, skipped 9 (packages); exit code 0; duration 122.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e2915ab0b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073928Z_reach_e2915ab`
