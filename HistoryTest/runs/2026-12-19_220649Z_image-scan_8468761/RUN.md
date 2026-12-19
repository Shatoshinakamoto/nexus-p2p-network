# 2026-12-19_220649Z_image-scan_8468761 — trivy: /usr/bin/pebble in ubuntu:26.04 base before and after removal

- **Date (UTC) / duration:** 2026-12-19T22:06:49Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** 84687615a868bf347100a7b7d3192faecdfb0210 / not recorded
- **Area / components under test:** image-scan (scan test)
- **Machine:** cloud container

## What was tested and why

GitHub 'Gateway + node compose smoke' failed on 69cefdc4: trivy found 6 fixable HIGH Go stdlib CVEs in usr/bin/pebble (Go 1.27.3) inside p2p-ai/runtime-tests. Check that removing the unused binary in the final stage clears that target.

## How it was run

trivy 0.76.1 image scan (HIGH,CRITICAL, --ignore-unfixed) of the pinned ubuntu:26.04 digest, then of a probe image = same base + 'RUN rm -f /usr/bin/pebble' (projects/input/Dockerfile.probe). trivy config over the repo. check-dockerfile-pins.py. The real runtime-tests image cannot be built here (github.com archive downloads refused by the proxy).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Base: usr/bin/pebble gobinary 6 HIGH. After rm: no gobinary target (5 OS package HIGHs remain in the bare probe only; the real images' pinned apt step updates those, and GitHub reported 0 OS findings for runtime-tests). trivy config: exit 0. Dockerfile pins: 45 files, 0 violations.

passed 3, failed 0, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `84687615a868` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/after-rm.log`: log of the run
- `logs/base.log`: log of the run
- `logs/trivy-config.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/Dockerfile.probe`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_220649Z_image-scan_8468761`
