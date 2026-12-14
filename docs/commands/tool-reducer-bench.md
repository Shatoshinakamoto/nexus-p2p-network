# `scripts/tool_reducer_bench.py`: tool-output reducer corpus and token count

## Purpose

This script produces the evidence for the keep-or-drop gate of the gateway's tool-output reducers
([features/tool-output-reducers.md](../features/tool-output-reducers.md)). The reducers stay only if they cut at least
20% of the tokens on real tool output and keep every failure line. It has two subcommands:

- `capture` writes small throw-away projects into a temp directory: a Go module, pytest and unittest suites, a cargo
  crate, a node:test suite, C files with a Makefile, a git repository with changes, a grep target and a log-writing
  program. It runs the **real** tools on them with the argv the sandbox uses and writes each output as a fixture,
  plus `manifest.json`. Each fixture names, by hand, the failure lines that must survive (`must_keep`). The capture
  fails if one of them is not in the raw output.
- `tokens` reads the report that the Go corpus test writes and counts every model-visible tool message before and
  after reduction with tiktoken's `o200k_base` BPE, next to the gateway's own bytes/4 estimate. It then applies the
  gate.

The Go test `TestToolReducerCorpus` (`P2P-AI-Gateways/Go/internal/gateway/tool_output_reducers_corpus_test.go`) is the
authority for "every failure line kept". This script re-checks the report.

## Synopsis

```sh
python3 -I scripts/tool_reducer_bench.py capture --out P2P-AI-Gateways/Go/internal/gateway/testdata/reducers
python3 -I scripts/tool_reducer_bench.py tokens --report DIR [--min-saving 0.20]
```

**Privileges:** an ordinary user. `capture` needs `go`, `python3` with pytest, `cargo`, `npm`/`node`, `make`, `gcc`
and `git` on `PATH`. `tokens` needs the `tiktoken` package. Nothing needs root.

## Options

| Subcommand | Option | Type | Default | Allowed | Description |
|---|---|---|---|---|---|
| `capture` | `--out DIR` | path | required | a directory | Where the fixtures (`NAME.stdout`, `NAME.stderr`) and `manifest.json` are written. Existing files of the same name are overwritten. |
| `tokens` | `--report DIR` | path | required | a directory | The directory the Go test wrote with `P2P_REDUCER_REPORT=DIR`: `summary.json` and `NAME.before.json` / `NAME.after.json`. `tokens.json` is written there. |
| `tokens` | `--min-saving F` | float | `0.20` | `0 <= F < 1` | The share of tokens the reducers must save over the whole corpus. |

Third-party commands that `capture` runs, with the flags it uses. They mirror the sandbox's `testFrameworks` and
`buildGitStatus`:

| Command | Flags used | Docs |
|---|---|---|
| `go test` | `./...`, `-v`, `-count=1`; env `GOPROXY=off`, `GOTOOLCHAIN=local`, `GOTELEMETRY=off`, `GOFLAGS=-mod=mod` | https://pkg.go.dev/cmd/go#hdr-Test_packages |
| `python3 -m pytest` | `-q` or `-v`, `-p no:cacheprovider` | https://docs.pytest.org/en/stable/reference/reference.html#command-line-flags |
| `python3 -m unittest` | `discover -q` | https://docs.python.org/3/library/unittest.html |
| `cargo test` | `--offline`, `--quiet`; env `CARGO_NET_OFFLINE=true`, `CARGO_TERM_COLOR=never` | https://doc.rust-lang.org/cargo/commands/cargo-test.html |
| `npm test` | `--silent`; env `NPM_CONFIG_OFFLINE=true` and the update/fund/audit switches off; the fixture's script runs `node --test --test-reporter=tap` | https://docs.npmjs.com/cli/commands/npm-test |
| `make` | `-k` (keep going after an error, so warnings in later files show) | https://www.gnu.org/software/make/manual/make.html#Options-Summary |
| `git` | `-c core.hooksPath=/dev/null -c core.pager=cat status --porcelain=v1 --branch --untracked-files=all`; fixture commits use a fixed identity `fixture@example.invalid` | https://git-scm.com/docs/git-status |
| `grep` | `-rn --include=*.py` | https://www.gnu.org/software/grep/manual/grep.html |

None of these flags is dangerous. Hooks are switched off (`core.hooksPath=/dev/null`), so a fixture repository cannot
run code through git.

## Environment

- `capture` gives each command a minimal environment: `PATH`, a temp `HOME`, `LANG=C.UTF-8`, the offline switches
  above, and `RUSTUP_HOME`/`CARGO_HOME` (taken from the caller, so rustup finds its toolchains; they hold no
  secrets).
- `tokens` reads `TIKTOKEN_CACHE_DIR` through tiktoken, if set. Without a cached `o200k_base` file, tiktoken downloads
  it once from openaipublic.blob.core.windows.net.

## Security

- Standard library only for `capture`. Every source file it runs is written by the script itself: planted bugs, no
  downloads, no package installs.
- Subprocesses get argv lists, never a shell (CWE-78), and a 300 s timeout each (CWE-400).
- Machine paths (the temp project, temp dir and temp home) are rewritten to `/workspace` before anything is written,
  so no local path or user name reaches the repository (CWE-200, CWE-532).
- `tokens` treats the report as data (`json.load`, no eval). It exits 2 when tiktoken is missing and never guesses a
  count.
- Run it with `python3 -I`, so a file planted in the working directory cannot be imported.

## Exit codes and output

| Code | Meaning |
|---|---|
| 0 | `capture`: every must_keep line is in the raw output. `tokens`: the gate is met |
| 1 | `capture`: a must_keep line is missing from the raw output (fix the label or the fixture). `tokens`: the gate is missed (too few tokens saved, a message grew, or a must_keep line was lost) |
| 2 | setup or usage error: a toolchain or tiktoken is missing, or `--min-saving` is out of range |

`capture` prints one line per fixture (exit code, line counts). `tokens` prints a table per fixture and totals for
o200k_base and for the gateway estimate, and writes `tokens.json`.

## Examples

```sh
# Basic: re-capture the corpus (outputs change only in timings and goroutine ids)
python3 -I scripts/tool_reducer_bench.py capture --out P2P-AI-Gateways/Go/internal/gateway/testdata/reducers

# Common: run the gate test with a report, then count real tokens
(cd P2P-AI-Gateways/Go && P2P_REDUCER_REPORT=/tmp/reducer-report go test ./internal/gateway/ -run TestToolReducerCorpus -count=1 -v)
python3 -m venv /tmp/tokvenv && /tmp/tokvenv/bin/pip install tiktoken==0.14.0
/tmp/tokvenv/bin/python -I scripts/tool_reducer_bench.py tokens --report /tmp/reducer-report

# Advanced: a stricter gate, with the tokenizer file cached for offline use
TIKTOKEN_CACHE_DIR=$HOME/.cache/tiktoken /tmp/tokvenv/bin/python -I scripts/tool_reducer_bench.py tokens \
  --report /tmp/reducer-report --min-saving 0.40
```

To add a fixture, add an entry to `FIXTURES` (name, tool, args, files, hand-written `must_keep`), re-capture, and
run the Go test. The test fails if a reducer drops one of the new must_keep lines.
