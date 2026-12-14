# 2026-12-12_212503Z_desktop-core_dd3f358 — Windows PC: desktop core + Tauri cargo test after the agents-test fix (pass)

- **Date (UTC) / duration:** 2026-12-12T21:25:03Z / not recorded
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** dd3f358910cb196a5591cfb78499b8d74fadd964 / PR 725
- **Area / components under test:** desktop-core (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

The PC's local-ci/desktop failed on PR 725. On the PC, the desktop core library tests failed 3 agents tests on Windows (no /bin/cat); the fix 76356941 makes the tests follow cfg!(windows). This run checks the fix on Windows: core cargo fmt + cargo test, and the Tauri shell cargo test.

## How it was run

Remote Control session on the owner's Windows PC, separate clone D:\p2p-ai-ci\pr725-desktop (not the owner's checkouts), git checkout dd3f3589, cargo fmt -- --check and cargo test -j 4 --no-fail-fast in P2P-AI-Desktop/core, cargo test -j 4 in P2P-AI-Desktop/app/src-tauri; hidden console.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Owner's Windows PC (rustc 1.99.1, x86_64-pc-windows-gnu), separate clone, commit dd3f3589, via Remote Control.

P2P-AI-Desktop/core: cargo fmt -- --check clean.
cargo test -j 4 --no-fail-fast: 217 passed, 0 failed, 13 ignored.
  library tests 134/0/0 (includes the 3 agents tests that failed at 8f8fff76:
    codex_profile_has_marker_provider_and_auth_command,
    apply_needs_a_key_then_writes_owner_only_files_and_view_reads_them_back,
    remove_deletes_only_what_the_app_wrote)
  current_setup 14/0/0, fabric_boards 5/0/0, gateway_admin 4/0/0, gateway_keys 3/0/0, host_check 2/0/0,
  join_file 9/0/0, join_issue 6/0/0, master_list_vectors 4/0/0, ollama 7/0/0, options_list 13/0/0,
  slot_board 3/0/0, split_info 6/0/0, winjobs 7/0/0; the 13 ignored are the *_live files.
P2P-AI-Desktop/app/src-tauri: cargo test -j 4: 4 passed, 0 failed, 0 ignored.
rustc did not crash in this run (dependencies were already built, so only the project's own crates recompiled).

Before the fix (commit 8f8fff76, same PC): core library tests 131 passed, 3 failed, all with
"called Result::unwrap() on an Err value: Io(\"no cat program at /bin/cat or /usr/bin/cat\")".
local-ci/desktop step 8 at 8f8fff76 was app/src-tauri cargo test and did not run any test: rustc crashed
(STATUS_ACCESS_VIOLATION, 0xc0000005) compiling the dependency brotli 9.1.2; intermittent (3 such crashes on
different crates in 60 kept local-ci runs); the same step passed in the separate clone.
Logs on the PC: D:\p2p-ai-ci\pr725-desktop\logs\core-test-dd3f358.log, tauri-test-dd3f358.log (not copied).

passed 221, failed 0, skipped 13.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

On Windows: git checkout dd3f3589; cd P2P-AI-Desktop/core && cargo fmt -- --check && cargo test -j 4 --no-fail-fast; cd ../app/src-tauri && cargo test -j 4

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_212503Z_desktop-core_dd3f358`
