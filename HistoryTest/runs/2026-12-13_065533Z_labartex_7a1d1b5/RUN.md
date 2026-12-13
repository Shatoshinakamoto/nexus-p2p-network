# 2026-12-13_065533Z_labartex_7a1d1b5 — ARTEX second-e2e code fixes: cloud unit/vet/build + hardening

- **Date (UTC) / duration:** 2026-12-13T06:55:33Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7a1d1b5bec87ffa0817694ce812a164da7df7c8e (plus uncommitted changes) / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Fix the four code faults the second PC container e2e exposed (ARTEX started but returned no real report): temp-dir sticky bit (os.ModeSticky), gateway driver wall budget under the runner kill, target-source read access for ARTEX's dropped agents, and an honest e2e verdict (not_started/partial/complete); plus a python-free healthcheck. CLOUD unit/vet/build + hardening only; the live container rerun is on the PC.

## How it was run

Representative command captured here is the nodes test; also run separately: nodes go vet; gateway go test -run Lab|lab; GOOS=windows/darwin build of p2plab-artex; compose-hardening-check --profile offline-lab-artex (45/0); py_compile -I on the e2e script.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

labartex ok, lab ok, p2plab-artex builds, p2psandbox ok; gateway lab tests ok; cross-OS build ok; compose-hardening 45/0; dockerfile-pins 44/2 (pre-existing main debug Dockerfile).

passed 3, failed 0, skipped 1 (packages); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go test ./cmd/p2plab-artex ./cmd/p2psandbox ./internal/labartex ./internal/lab

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065533Z_labartex_7a1d1b5`
