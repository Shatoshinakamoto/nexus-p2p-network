# `scripts/go_test_parts.py` - the tests of one slow Go package, side by side

## Purpose

`go test` runs the tests of one package one after another. The gateway package has about 1,700 tests that mostly wait for
timers, so one process needs about 190 s while the processor idles. This script builds the test program once, starts
several processes that each run every n-th test, and adds the results up: about 55 s with four parts on a machine with
four cores (measured 2026-12-22, same tests, same results; run
[2026-12-22_143516Z_embodied-gap-board_90c3874](../../HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874/RUN.md)).

It is a development helper. CI keeps `go test -race ./...`; product code never calls it.

```
python3 scripts/go_test_parts.py [--module DIR] [--package ./PATH] [--parts N] [--run PATTERN] [--race]
                                 [--timeout SECONDS] [--keep-logs]
python3 -I scripts/test_go_test_parts.py          # its own unit tests
```

**Privileges.** An ordinary user. It needs the Go toolchain on `PATH`, writes only to a private temporary folder and
opens no network connection of its own (the tests it runs use loopback).

## Options

| Option | Type, default | Allowed values | What it does |
|---|---|---|---|
| `--module` | folder, `P2P-AI-Gateways/Go` | a folder with a `go.mod` inside this repository | The Go module. |
| `--package` | path, `./internal/gateway` | one package, for example `./internal/gateway`; no `...`, no `..` | The package whose tests are split. |
| `--parts` | number, `4` | 1 to 16 | How many processes run at the same time. More than the number of cores makes tests with short time limits fail for no reason. |
| `--run` | Go pattern, `.` | any `go test -run` pattern for top-level names | Runs only the tests that match. |
| `--race` | switch, off | | Builds with the race detector. The gateway build then takes about 45 s and each part needs far more memory. |
| `--timeout` | seconds, `600` | 1 or more | A part that runs longer is stopped by the Go test program, which prints where it hung. |
| `--keep-logs` | switch, off | | Keeps the full output and prints its folder. **Read the logs before you share them**: they hold everything the tests logged. |

Environment variables: none of its own; `go` reads its usual ones (`GOFLAGS`, `GOCACHE`, `GOOS`).

## Output and exit codes

```
part 1: ok   432 tests, done after 50 s
...
ok: ./internal/gateway: 1726 tests, passed 1708, failed 0, skipped 18, 4 parts
```

A failed test is printed with its `_test.go` lines, a panic or data race with its first line.

| Code | Meaning |
|---|---|
| 0 | every listed test passed or was skipped |
| 1 | a test failed, a part ended without a result for one of its tests, nothing matched, or the build failed |
| 2 | wrong options |

## How it is secure

| Risk | Control | Standard |
|---|---|---|
| A crash is reported as a pass | The tests are listed first; a listed test without a result makes the run fail, also when the process ended with code 0 | NIST SSDF PW.8 |
| An option turned into a command | Argument lists, never a shell; `--package` is matched against an allow-list; `--module` has to stay inside the repository | CWE-78, CWE-88, CWE-22 |
| Secrets in test logs | Only test names, counts and `_test.go` lines of failed tests are printed; the logs are in a folder only this user can read and are removed | CWE-532, CWE-377, CWE-459 |

## Examples

```sh
python3 scripts/go_test_parts.py                                   # the whole gateway package
python3 scripts/go_test_parts.py --run 'Embodied|Gap|Commons'      # one area
python3 scripts/go_test_parts.py --race --run 'Hands' --parts 2    # with the race detector
python3 scripts/history_test.py run --area gateway --kind integration ... -- python3 scripts/go_test_parts.py
```

## Limits and troubleshooting

* Tests of one package can depend on each other through package variables. A test that passes only after another one can
  fail here; that is a fault of the test. None is known in the gateway package.
* `too many tests for one command line`: Windows allows 32,767 characters; use more `--parts`.
* Tests with short time limits can fail on a busy machine. Run the named test alone before you look for a fault in the
  code: `go test -count=5 -run '^TestName$' ./internal/gateway`.
* Not tried on Windows yet.

Dependencies: Python 3.9 or newer (standard library only) and Go; nothing to check for known vulnerabilities.
