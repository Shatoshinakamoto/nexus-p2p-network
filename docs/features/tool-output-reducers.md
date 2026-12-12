# Tool-output reducers for agent runs (opt-in)

## 1. Overview

In an agent run the model reads every tool result in full, on every later step. Exec tools are the worst offenders:
`run_tests`, `run_command`, `run_python` and `git_status` return the program's whole stdout and stderr (up to 1 MiB
each). Most of that is noise to the model. Examples are verbose `=== RUN` / `--- PASS` lines, pytest progress dots
and `PASSED` lines, hundreds of untracked files under `build/` or `.venv/`, and a warning repeated 60 times. Each of
those lines costs prompt tokens and prefill time again on every later step. A result over 48 KiB is refused outright
(`result_too_large`), even when the one failure that matters is in it.

The **tool-output reducers** shorten those streams before the model reads them. They drop passing-test, progress and
repeated lines and keep every error and failure line. They are **off by default**; the gateway owner turns them on
with `GATEWAY_TOOL_OUTPUT_REDUCERS` (section 4).

Added 2026-12-12 as build batch B3 of the tool-integrations plan
(`/mnt/project-files/brainstorm-tool-triage/pass-2/pass-2-perspectives-and-plan.md`). The plan had a keep-or-drop
gate: keep the reducers only if, on real tool output, they cut at least 20% of the tokens and keep 100% of the
failure lines. They passed: **56.1% fewer tokens** (o200k_base tokenizer) on a 17-fixture corpus of real output, with
every hand-labelled failure line kept (section 8).

Code: `P2P-AI-Gateways/Go/internal/gateway/tool_output_reducers.go`. It is called from `agentToolCall` in
`agent_runs_exec.go` just before the result is wrapped for the model (`agentToolContent`).

## 2. How it works

```mermaid
flowchart LR
    S[sandbox job: stdout, stderr] --> V[sandboxToolView: structured result, tests parsed from the FULL output]
    V --> K{toolReduceKind}
    K -- go test --> G[go_test]
    K -- pytest --> P[pytest]
    K -- git_status --> GS[git_status]
    K -- other test runner / build program --> B[build_log]
    K -- any other program, run_python --> D0[exact repeats only]
    G & P & B --> C[clip long non-failure lines] --> D[dedup]
    GS --> F
    D0 --> F
    D --> F{fail-safe: every failure line still there?}
    F -- yes --> M[model reads the short copy + output_reduced]
    F -- no --> O[model reads the original]
```

1. **Which reducer.** `toolReduceKind` picks one from the tool and its arguments:

   | Call | Reducer |
   |---|---|
   | `git_status` | `git_status` |
   | `run_tests` with `framework: go` / `pytest` | `go_test` / `pytest` |
   | `run_tests` with `unittest`, `cargo`, `npm`, `make` | `build_log` |
   | `run_command` `go test …` | `go_test` |
   | `run_command` `go build`/`vet`/`install`/`generate` | `build_log` |
   | `run_command` `pytest …`, `python3 -m pytest …` | `pytest` |
   | `run_command` with a build or test program (list below) or `python -m unittest`/`build`/`pip`/`compileall`/`mypy`/`ruff`/`flake8`/`pylint`/`black`/`tox`/`nox` | `build_log` |
   | `run_command` with **any other program** (`cat`, `grep`, `ls`, `python3 script.py`, `go run`), and `run_python` | none: only **exactly** repeated lines are folded |
   | `rerun_failures`, `test_matrix`, `git_diff`, `git_log`, read tools, checkers | never reduced |

   `rerun_failures` asks for the full output of failed tests on purpose. Diffs and file contents are the data the
   model asked for. Checkers (`diagnostics`, `format_check`) already return structured findings.

   **Build and test programs** (the `buildPrograms` allow-list in the code, added 2026-12-12 for B3): `make`,
   `gmake`, `cmake`, `ctest`, `ninja`, `meson`, `bazel`, `bazelisk`, `cargo`, `rustc`, `gcc`, `g++`, `cc`, `c++`,
   `clang`, `clang++`, `tsc`, `npm`, `npx`, `yarn`, `pnpm`, `jest`, `vitest`, `mocha`, `eslint`, `gradle`, `gradlew`,
   `mvn`, `mvnw`, `dotnet`, `javac`, `ant`, `sbt`, `mix`, `tox`, `nox`, `pip`, `pip3`, `uv`, `poetry`, `mypy`, `ruff`,
   `flake8`, `pylint`, `golangci-lint`, `swift`, `phpunit`, `rspec`, `rake`, `bundle`. Each is a program whose output
   is a build or test log. A program that is not on the list is treated as data, which is the safe side: its output
   is not shortened beyond exact repeats. To add one, add it to `buildPrograms` with a test case in
   `TestToolReduceKind` and a line here. A gateway maintainer approves the change in review.

2. **The reducers.** Each one only **drops** lines. The only text it adds is a fixed marker.

   | Reducer | Drops | Keeps |
   |---|---|---|
   | `go_test` | the output of every test that passed or was skipped: its `=== RUN` line, its logs, its `--- PASS` line (in `-v` output a test's lines are held until its result line arrives); bare `PASS`; `? pkg [no test files]` (counted in `go_packages_without_tests`) | failing tests whole, with their `=== RUN` lines so logs stay labelled; build errors; panics and goroutine traces; `ok` and `FAIL` package lines; tests that never reported (a panic or timeout cut them short) |
   | `pytest` | the session header (`platform`, `rootdir`, `plugins` …), progress lines, `PASSED`/`SKIPPED`/`XFAIL`/`XPASS` lines, the `PASSES` section, the warnings summary after 12 lines, the docs link | `collected N items`, `FAILURES` and `ERRORS` whole, `FAILED` lines, the short test summary, the final count line |
   | `git_status` | 5 or more untracked files below one folder that holds no tracked change, folded into `?? build/ (150 untracked files below this folder)` | the branch line, every tracked change, conflict (`UU` …) and rename, untracked files that are not folded, quoted (escaped) paths |
   | `build_log` | everything else, as one `[... N lines omitted ...]` marker per gap; passing-test lines (`name ... ok`, TAP `ok N` blocks, check marks) even as context | the first 5 and last 15 lines; every failure line with 2 lines before and 6 after; every compiler diagnostic (`file:line[:col]: …`); whole Python tracebacks; whole TAP `not ok` blocks; the first 3 warnings of each kind; repeats of a kept line, so dedup can count them |
   | clip | the middle of a non-failure line over 512 bytes (`[... N bytes omitted ...]`; for example pytest's parametrize list) | failure lines whole; never applied to `git_status` paths |
   | `dedup` | runs of 3 or more identical lines become the line plus `[... previous line repeated N more times ...]`; **in logs only**, runs of 4 or more lines that differ only in numbers become the first and last line around `[... N similar lines omitted ...]` | failure lines and diagnostics are never folded as "similar" (each is its own finding) |

   A failure line is any line with a failure word (`error`, `fail`, `failed`, `fatal`, `panic`, `exception`,
   `traceback`, `assertion`, `undefined`, `undeclared`, `cannot`, `denied`, `timeout`, `aborted`, `killed` and
   similar), or one that starts with a failure mark (`E   `, `not ok`, `--- FAIL`, `FAIL`, `FAILED`, `ERROR`). The
   definition is broad on purpose. A line kept for nothing costs a few tokens; a failure line dropped costs the run.

3. **Fail-safe.** After a stream is reduced, every failure line of the original must still be in the result. The one
   exception is a line the typed reducer proved harmless: the output of a test that passed (a passing test that logs
   "expected error: not found"), or a folded untracked file name such as `logs/error.log`. If any other failure line
   is missing, the model gets the original stream, and the call's `tool.completed` event gets
   `reduce_fallback: true`. Streams under 30 lines are never touched. A result that would not get shorter is sent as
   it is.

4. **What the model sees.** The result keeps its shape. `stdout` and `stderr` are the shortened copies, every other
   field (`exit_code`, `status`, the `tests` object, which is parsed from the **full** output) is unchanged, and
   `output_reduced` is added:

   ```json
   {"by": ["go_test"], "lines_before": 194, "lines_after": 23, "go_packages_without_tests": 1,
    "note": "the gateway removed passing-test, progress and repeated lines; every error and failure line is kept"}
   ```

   The run counts the bytes kept out of the conversation in `reduced_tool_bytes` (run object). The call's
   `tool.completed` event carries `reduced_bytes`. The desktop's tokens-saved view (B4) reads both.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A reducer hides the failure the model must fix | Fail-safe: every failure line of the input must be in the output, unless the typed reducer proved it is a passing test's output or a folded file name; otherwise the original goes out. The corpus test checks hand-labelled failure lines on real output; a test installs a faulty reducer and checks that the fail-safe catches it | CWE-693, NIST SI-10, SI-11 |
| A reducer invents or changes tool text | Reducers only drop lines. Markers and the note are fixed gateway text with numbers only. `FuzzToolReducers` checks on random input that every output line is an input line, a marker, a clipped input line or a git fold line | CWE-345, OWASP LLM01 |
| Data the model asked for is cut (a `cat`, a `grep`, a script's printout) | Only known build and test programs get `build_log`; any other program and `run_python` get exact-repeat folding only; `git_diff`, read tools and `rerun_failures` are never reduced; diagnostics are never folded as "similar" | CWE-20 (integrity of the evidence) |
| Hostile output that exhausts the gateway | Only streams of 30 to 50,000 lines are processed. All patterns are RE2 (linear time). Block scans stop at 80 lines. The input was already capped at 1 MiB per stream by the run result parser | CWE-400, CWE-1333, NIST SC-5 |
| Prompt injection in the output | The text is only split, matched and copied, never executed or followed. The result stays `untrusted: true` | OWASP LLM01 |
| Silent misconfiguration | Off by default. An unknown reducer name fails the start (`validToolReducerConfig`). The setting changes only what the model reads, never what runs or what is approved | NIST CM-6, CM-7 |
| Leaking content into logs and events | Events and the run object carry byte counts and a flag only, never tool text | CWE-532, NIST AU-9 |

These controls follow the standards named. That alone does not make the gateway compliant with any of them: formal
compliance needs an assessment.

## 4. How to use it

Set `GATEWAY_TOOL_OUTPUT_REDUCERS` in the gateway's environment (`gateway-settings.env` in the volunteer stack) and
restart the gateway:

| Value | Effect |
|---|---|
| `off` (default), `none`, empty | nothing is reduced |
| `all` | every reducer: `go_test,pytest,git_status,build_log,dedup` |
| a list, for example `go_test,pytest,dedup` | only those; a typed reducer not listed leaves its tool's output alone, and `dedup` alone folds repeats everywhere |

```sh
# Every reducer (recommended once you have tried it on your own runs)
GATEWAY_TOOL_OUTPUT_REDUCERS=all ./gateway

# Only test output and repeats; git status and build logs stay whole
GATEWAY_TOOL_OUTPUT_REDUCERS=go_test,pytest,dedup ./gateway
```

Then start agent runs as usual (`POST /v1/agents/runs`, [agent-runs.md](agent-runs.md)). To see the effect, read the
run (`GET /v1/agents/runs/{id}`): `reduced_tool_bytes` is the total kept out of the conversation, and each
`tool.completed` event of the run's event stream has `reduced_bytes`. Divide by about 4 for tokens.

Settings table row: [configuration/gateway-compose.md](../configuration/gateway-compose.md) (`GATEWAY_TOOL_OUTPUT_REDUCERS`).

To measure on your own output, add a fixture to `scripts/tool_reducer_bench.py`. Then capture it, run the corpus
test, and count tokens ([commands/tool-reducer-bench.md](../commands/tool-reducer-bench.md)).

Since B4 (2026-12-12) the bytes saved also go to a per-key, per-month ledger: the key sees them on `GET /v1/usage`
(`tool_output_bytes_saved`, `tool_output_tokens_saved_est` = bytes / 4) and the operator on the desktop Usage page
and `GET /v1/admin/usage/summary` ([usage-page.md](usage-page.md)). The ledger is in memory, per replica.

## 5. Dependencies

| Dependency | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library (`regexp` RE2, `strings`, `maps`, `slices`) | Go toolchain of the gateway module | the reducers | no new module; the gateway's `govulncheck` covers it |
| tiktoken (dev tool only, never shipped) | 0.14.0, with regex 2026.12.10 and requests 2.34.2 (urllib3 2.8.0, idna 3.22, certifi 2026.11.20, charset-normalizer 3.5.3) | `scripts/tool_reducer_bench.py tokens` counts o200k_base tokens | OSV.dev queried 2026-12-12: no advisories for any of them. MIT licence. It downloads the o200k_base file from openaipublic.blob.core.windows.net on first use; set `TIKTOKEN_CACHE_DIR` to reuse it offline |
| Toolchains for `capture` (dev only) | go 1.24.7, Python 3.13.18 + pytest 9.1.1, cargo 1.97.0, node 22.23.5 + npm 10.9.9, gcc 13.3.0, GNU Make 4.3, git 2.43.0 (as recorded in `testdata/reducers/manifest.json`) | produce the real outputs of the corpus | toolchains of the cloud machine; not shipped |

## 6. Limitations and known risks

- **Heuristics, not parsers.** The reducers know the shapes of go test, pytest, cargo, TAP (node:test), unittest, gcc
  and make output. A runner with an unusual format falls back to `build_log`. That keeps failure lines and a lot of
  context, but saves less.
- **Context can still be cut.** `build_log` keeps 2 lines before and 6 after a failure line. A long explanation with
  no failure word further away (for example line 12 of a compiler note) is replaced by a marker. The model can re-run
  the command, or use `rerun_failures`, which is never reduced.
- **The fold of untracked files** is a summary: `?? build/ (150 untracked files below this folder)` does not say which
  files they are. `list_files` lists them.
- **Short quiet outputs gain nothing.** A stream under 30 lines (for example `go test ./...` or `pytest -q` with few
  failures) is left as it is; that is 0% on 7 of the 17 fixtures.
- **The corpus is small.** Its 17 fixtures came from throw-away projects, captured on one machine. The savings on
  your runs depend on how chatty your tests are. Without the two largest wins (`git_status_untracked`,
  `pytest_v_fail`) the corpus still saves 41.8%.
- **The fail-safe is conservative.** A run whose untracked folder names or passing-test logs look like failures in an
  unproven place is sent whole (`reduce_fallback: true`). That costs tokens, not correctness.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The gateway does not start: `GATEWAY_TOOL_OUTPUT_REDUCERS must be off, all, or a list of …` | A typo in the list. Use only `go_test`, `pytest`, `git_status`, `build_log`, `dedup`, or `all`/`off`. |
| No `output_reduced` in a result | The stream had fewer than 30 lines, the tool is never reduced (section 2), its reducer is not listed, or the shortened text would not have been shorter. |
| `tool.completed` has `reduce_fallback: true` | The fail-safe sent the original: a failure line would have been dropped in a place no reducer could prove harmless. Nothing is lost. If it happens often for one tool, capture that output as a corpus fixture and report it. |
| The model asks to run the same command again for "the full output" | Expected now and then. Turn off the reducer for that tool family (leave it out of the list), or let the model use `rerun_failures`. |
| A `run_command` with your build tool is not shortened | The program is not on the `buildPrograms` list (it is treated as data). Add it as described in section 2. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [2026-12-12_145408Z_gateway_18edd1d](../../HistoryTest/runs/2026-12-12_145408Z_gateway_18edd1d/RUN.md) | `go test ./...` in `P2P-AI-Gateways/Go`: every package, with the new tests | pass, 11 of 11 packages |
| [2026-12-12_145658Z_gateway-reducers_18edd1d](../../HistoryTest/runs/2026-12-12_145658Z_gateway-reducers_18edd1d/RUN.md) | the 9 reducer tests (setting, selection, fail-safe with a faulty reducer, go test, git status, dedup, result shape, a whole agent run, the corpus gate with bytes/4) | pass, 9 of 9 |
| [2026-12-12_145707Z_gateway-reducers-tokens_18edd1d](../../HistoryTest/runs/2026-12-12_145707Z_gateway-reducers-tokens_18edd1d/RUN.md) | the corpus counted with tiktoken 0.14.0 `o200k_base` | pass: 39578 → 17360 tokens, 56.1% fewer, gate met |
| [2026-12-12_145713Z_gateway-reducers-fuzz_18edd1d](../../HistoryTest/runs/2026-12-12_145713Z_gateway-reducers-fuzz_18edd1d/RUN.md) | `FuzzToolReducers` for 45 s (70,513 executions) | pass, no crasher |

Corpus gate, 2026-12-12 (17 fixtures of real output; `TestToolReducerCorpus` plus `tool_reducer_bench.py tokens`):

| Fixture | Tool | o200k tokens before | after | Saved | Reducers |
|---|---|---:|---:|---:|---|
| go_test_verbose_fail | `run_command go test -v ./...` | 2672 | 488 | 81.7% | go_test |
| go_test_fail | `run_tests go` (19 lines) | 485 | 485 | 0.0% | — |
| go_test_panic | `run_command go test -v ./...` | 2829 | 519 | 81.7% | go_test |
| go_test_build_error | `run_command go test -v ./...` | 2576 | 265 | 89.7% | go_test |
| pytest_q_fail | `run_tests pytest` | 1691 | 886 | 47.6% | pytest (+ clip) |
| pytest_v_fail | `run_command python3 -m pytest -v` | 6138 | 984 | 84.0% | pytest, dedup |
| pytest_collect_error | `run_tests pytest` (16 lines) | 355 | 355 | 0.0% | — |
| pytest_pass_small | `run_tests pytest` (2 lines) | 177 | 177 | 0.0% | — |
| unittest_fail | `run_tests unittest` (22 lines) | 391 | 391 | 0.0% | — |
| cargo_test_fail | `run_tests cargo` (quiet) | 401 | 401 | 0.0% | — |
| cargo_test_verbose_fail | `run_command cargo test --offline` | 1118 | 483 | 56.8% | build_log |
| npm_node_test_fail | `run_tests npm` (node:test, TAP) | 2621 | 841 | 67.9% | build_log |
| make_gcc_error | `run_command make -k` | 1208 | 490 | 59.4% | build_log, dedup |
| git_status_untracked | `git_status` | 5760 | 270 | 95.3% | git_status |
| git_status_small | `git_status` (3 lines) | 137 | 137 | 0.0% | — |
| grep_listing | `run_command grep -rn` (data) | 3186 | 3186 | 0.0% | — (left whole on purpose) |
| retry_log | `run_command python3 fetch.py` (data program) | 7833 | 7002 | 10.6% | dedup (exact repeats only) |
| **Total** | | **39578** | **17360** | **56.1%** | gateway estimate (bytes/4): 55.8% |

Every `must_keep` line of every fixture was in the reduced output (0 missing), the fail-safe did not trip, and no
message grew. Gate: at least 20% fewer tokens and 100% of failure lines kept: **met**.
