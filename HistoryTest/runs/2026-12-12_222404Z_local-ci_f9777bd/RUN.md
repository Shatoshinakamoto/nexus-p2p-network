# 2026-12-12_222404Z_local-ci_f9777bd — PC local-ci full pass on main f9777bd9 (4/4 green: test-all, desktop, volunteer-setup-ps1, scripts)

- **Date (UTC) / duration:** 2026-12-12T22:24:04Z / 1518.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** f9777bd960dacb86c9ae8bda4c7b5b343c2eb380 / main
- **Area / components under test:** local-ci (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Full Windows PC local-ci pass on main after the Windows test fixes (PRs 721, 727, 730, 731): scripts/test-all.ps1 (gateway Go, gateway core TS, conformance, node Go, clients, node Rust/Python/TS, node C++, runtime C++, web), desktop (10 steps), volunteer setup.ps1, scripts checks

## How it was run

local-ci runner (scheduled task, every 15 min) on main push; raw logs copied in afterwards

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4/4 checks success: test-all 2 steps (18m13s), desktop 10 steps (6m32s), volunteer-setup-ps1 1 step (8s), scripts 3 steps (24s)

passed 4, failed 0, skipped not counted; duration 1518.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

Pheonix: finish idle threads without skipping required PC runs; this is the full PC pass after the cloud-first merges

## How to reproduce

Check out commit `f9777bd960da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desktop.log`: log of the run
- `logs/scripts.log`: log of the run
- `logs/test-all.log`: log of the run
- `logs/volunteer-setup-ps1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222404Z_local-ci_f9777bd`
