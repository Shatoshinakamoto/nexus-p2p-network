# `scripts/fuzz_all.py` - every Go fuzz test, for a fixed time each

*Added 2026-12-26 (roadmap row PRC-B-06).*

## Purpose

`go test ./...` runs a fuzz test only with its saved examples. Go looks for new inputs only with `-fuzz`, and that takes
one test of one package per call. This script finds all fuzz tests of the two Go modules (36 on 2026-12-26: 18 in the
gateway, 18 in the node) and starts them one after another. The weekly job
[configuration/fuzz-workflow.md](../configuration/fuzz-workflow.md) uses it. What the tests check is in
[features/fuzz-testing.md](../features/fuzz-testing.md).

```
python3 scripts/fuzz_all.py [--module DIR] [--run PATTERN] [--seconds N] [--list] [--private-findings]
python3 -I scripts/test_fuzz_all.py          # its own unit tests
```

**Privileges.** An ordinary user. It needs the Go toolchain on `PATH`. Go writes new examples to its own cache
(`$GOCACHE/fuzz`) and an input that breaks a test to `testdata/fuzz/<test>/` beside the test.

## Options

| Option | Type, default | Allowed values | What it does | Security |
|---|---|---|---|---|
| `--module` | folder, both | `P2P-AI-Gateways/Go`, `P2P-AI-Nodes/Go`; repeatable | Only this module. | Fixed list, and the folder has to be in this repository (CWE-22) |
| `--run` | regular expression, all | any valid expression | Only fuzz tests whose name matches. | Compared with names only, never part of a command |
| `--seconds` | number, `60` | 1 to 3600 | Time for each test, as Go's `-fuzztime`. The build comes on top. | A test that runs 5 minutes past its time is stopped (CWE-400) |
| `--list` | switch, off | | Prints the tests and stops. | |
| `--private-findings` | switch, off | | Names a failing test but prints neither its input nor its output. | Use it wherever other people can read the log (CWE-200, CWE-532) |

There are no short forms. Environment variables: none of its own; `go` reads its usual ones (`GOCACHE`, `GOFLAGS`).

## Output and exit codes

```
[1/18] P2P-AI-Gateways/Go ./internal/accounts FuzzCBOR: ok, 126684 inputs in 51 s
...
18 of 18 fuzz tests passed
```

| Code | Meaning |
|---|---|
| 0 | every test ran its time and passed |
| 1 | at least one test failed, hung, tried no input, or did not build |
| 2 | wrong options, or no fuzz test found |

Go sometimes reports the end of `-fuzztime` itself as a failure (`context deadline exceeded`, with no saved input). Such a
test gets one more run. If it ends the same way again, it counts as failed.

## Examples

```sh
python3 scripts/fuzz_all.py --list
python3 scripts/fuzz_all.py --seconds 10                                # all of them, about 5 minutes for a module
python3 scripts/fuzz_all.py --run '^FuzzParseChatRequest$' --seconds 600  # one test, longer
```

## When a test fails

1. Keep the finding to yourself and the maintainers until it is fixed ([SECURITY.md](../SECURITY.md)): the input can be an attack.
2. The output names the saved input. Repeat it: `go test ./internal/<package> -run '^FuzzName$/<file name>'`.
3. Fix the code, and commit the saved input together with the fix. From then on the ordinary tests try it on every change.

## Limits

* Go's fuzzing finds panics, hangs and broken rules of a test, not data races.
* Not tried on Windows yet.
* The C++ and JavaScript fuzz tests are not part of it ([commands/runtime-fuzz-targets.md](runtime-fuzz-targets.md),
  [features/fuzz-testing.md](../features/fuzz-testing.md) section 8).

Dependencies: Python 3.9 or newer (standard library only) and Go; no package to check for known vulnerabilities.
