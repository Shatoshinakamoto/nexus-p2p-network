# 2026-12-12_145707Z_gateway-reducers-tokens_18edd1d — Tool-output reducer corpus counted with a real tokenizer (o200k_base)

- **Date (UTC) / duration:** 2026-12-12T14:57:07Z / 0.5 s
- **Requested by / task or thread:** tool-integrations thread, build batch B3
- **Commit / branch / PR:** 18edd1da5081d535d194af1e8a2617196fc605ce / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** gateway-reducers-tokens (eval test)
- **Machine:** cloud container

## What was tested and why

Counts every model-visible tool message of the 17-fixture corpus before and after reduction with tiktoken's o200k_base BPE (not the gateway's bytes/4 estimate) and applies the gate: at least 20% fewer tokens over the corpus, no fixture grows, no must_keep line lost.

## How it was run

Input: the report written by the previous run (2026-12-12_145658Z_gateway-reducers_18edd1d) on the same commit. tiktoken 0.14.0 in a scratch venv (regex 2026.12.10, requests 2.34.2; OSV.dev: no advisories on 2026-12-12).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -m venv /tmp/tokvenv && /tmp/tokvenv/bin/pip install tiktoken==0.14.0 && /tmp/tokvenv/bin/python -I scripts/tool_reducer_bench.py tokens --report /tmp/reducer-report

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/cargo_test_fail.after.json`: test project as it was given to the test
- `projects/input/cargo_test_fail.before.json`: test project as it was given to the test
- `projects/input/cargo_test_verbose_fail.after.json`: test project as it was given to the test
- `projects/input/cargo_test_verbose_fail.before.json`: test project as it was given to the test
- `projects/input/git_status_small.after.json`: test project as it was given to the test
- `projects/input/git_status_small.before.json`: test project as it was given to the test
- `projects/input/git_status_untracked.after.json`: test project as it was given to the test
- `projects/input/git_status_untracked.before.json`: test project as it was given to the test
- `projects/input/go_test_build_error.after.json`: test project as it was given to the test
- `projects/input/go_test_build_error.before.json`: test project as it was given to the test
- `projects/input/go_test_fail.after.json`: test project as it was given to the test
- `projects/input/go_test_fail.before.json`: test project as it was given to the test
- `projects/input/go_test_panic.after.json`: test project as it was given to the test
- `projects/input/go_test_panic.before.json`: test project as it was given to the test
- `projects/input/go_test_verbose_fail.after.json`: test project as it was given to the test
- `projects/input/go_test_verbose_fail.before.json`: test project as it was given to the test
- `projects/input/grep_listing.after.json`: test project as it was given to the test
- `projects/input/grep_listing.before.json`: test project as it was given to the test
- `projects/input/make_gcc_error.after.json`: test project as it was given to the test
- `projects/input/make_gcc_error.before.json`: test project as it was given to the test
- `projects/input/npm_node_test_fail.after.json`: test project as it was given to the test
- `projects/input/npm_node_test_fail.before.json`: test project as it was given to the test
- `projects/input/pytest_collect_error.after.json`: test project as it was given to the test
- `projects/input/pytest_collect_error.before.json`: test project as it was given to the test
- `projects/input/pytest_pass_small.after.json`: test project as it was given to the test
- `projects/input/pytest_pass_small.before.json`: test project as it was given to the test
- `projects/input/pytest_q_fail.after.json`: test project as it was given to the test
- `projects/input/pytest_q_fail.before.json`: test project as it was given to the test
- `projects/input/pytest_v_fail.after.json`: test project as it was given to the test
- `projects/input/pytest_v_fail.before.json`: test project as it was given to the test
- `projects/input/retry_log.after.json`: test project as it was given to the test
- `projects/input/retry_log.before.json`: test project as it was given to the test
- `projects/input/summary.json`: test project as it was given to the test
- `projects/input/tokens.json`: test project as it was given to the test
- `projects/input/unittest_fail.after.json`: test project as it was given to the test
- `projects/input/unittest_fail.before.json`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tokens.json`: result file
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_145707Z_gateway-reducers-tokens_18edd1d`
