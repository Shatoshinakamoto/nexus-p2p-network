# 2026-12-19_135800Z_ci-local-cpp-web_e799711 — Node C++, Runtime C++ and Web CI steps with offline dependency sources

- **Date (UTC) / duration:** 2026-12-19T13:58:00Z / not recorded
- **Requested by / task or thread:** thread-sync-repos-fix-ci
- **Commit / branch / PR:** e7997112 / not recorded
- **Area / components under test:** ci-local-cpp-web (integration test)
- **Machine:** cloud container

## What was tested and why

The C++ steps the previous run could not configure because the cloud proxy refuses github.com archive downloads.

## How it was run

Same commands as CI, with FETCHCONTENT_SOURCE_DIR_<dep> pointing at git clones of the pinned tags and the official libsodium tarball (SHA-256 matched the pin). Web: npm ci, lint, build.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Node C++ and Runtime C++ configured, built and their tests passed; Web build passed (Next static + dynamic routes).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cmake -S <dir> -B build -DFETCHCONTENT_SOURCE_DIR_JSON=<clone> ...; ctest --test-dir build

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cpp-web-offline-sources.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_135800Z_ci-local-cpp-web_e799711`
