# `P2P-AI-Gateways/conformance/run.py`

## Purpose

Runs the gateway API conformance suite: builds and starts each selected gateway on `127.0.0.1` with a mock node,
sends the requests in `cases.json` and checks the answers. Exit 0 only when no case failed. Design and coverage:
[features/gateway-conformance.md](../features/gateway-conformance.md).

## Synopsis

```
python3 P2P-AI-Gateways/conformance/run.py [-g LIST] [--cases FILE] [--only TEXT] [--no-build]
                                           [--report FILE] [--keep-logs DIR] [--timeout SECONDS] [--list] [-v]
python3 -m unittest P2P-AI-Gateways/conformance/test_run.py
```

It can be run from any directory; paths are resolved from the script's location.

## Privileges

An ordinary user. It opens listeners on `127.0.0.1` only (one ephemeral port per gateway and per mock), writes build
output into the decentralized packages' `dist` folders when `dts` is selected, and a
temporary directory that it deletes at the end. It never needs root and never uses Docker.

## Options

| Option | Argument | Default | Allowed values | Description |
|---|---|---|---|---|
| `-g`, `--gateway` | comma-separated list | `go` | `go`, `dts` | Gateways to test, in this order. `go` is `P2P-AI-Gateways/Go`; `python`, `ts` and `rust` were removed with ADR-031. `dts` is the TypeScript gateway in `decentralized/gateway`; it builds the protocol library, `decentralized/gateway-core` and itself, and follows the `ts` rules for cases limited to some gateways. **The default checks the Go gateway only**; name both after a change to the API, as CI on Linux does. |
| `--cases` | path | `cases.json` next to the script | a suite file, format in [files/gateway-conformance-cases.md](../files/gateway-conformance-cases.md) | Use another suite file, for example while writing new cases. It is validated before anything starts. |
| `--only` | text | all cases | any text | Run only cases whose id contains the text. Setup cases (`setup.*`), cases that save a value for later cases, and the cases that a selected case names in `needs` also run, so a case picked alone still passes. |
| `--no-build` | none | off (build first) | | Use existing builds. By default the runner builds the Go gateway into its temporary directory and, for `dts`, runs `npm run build` (and `npm ci` when `node_modules` is missing) in the three decentralized packages. |
| `--report` | path | none | a writable file | Write a JSON report: `suite_version`, `finished` (UTC), `summary` (pass, fail, skip per gateway) and `results` (gateway, profile, id, status, detail, spec, ms). Secrets are redacted. |
| `--keep-logs` | directory | none (logs deleted) | a writable directory | Copy each gateway's log (`<gateway>-<profile>.log`) there, with the run's secrets redacted. |
| `--timeout` | seconds | `30` | 1 to 600 | Time limit for each request. |
| `--list` | none | off | | Print every case (profile, id, SPEC reference, gateway limits) and exit without starting anything. |
| `-v`, `--verbose` | none | off | | Print the detail of passing cases too, and the last lines of the gateway log after a failure. |

### Third-party commands it runs

| Command | When | Flags used | Notes |
|---|---|---|---|
| `go build -o <tmp>/gateway-go ./cmd/gateway` | Go selected | `-o` | [go build](https://pkg.go.dev/cmd/go#hdr-Compile_packages_and_dependencies) |
| `npm ci`, `npm run build` | `dts` selected and building | none | `npm ci` only without `node_modules`; [npm ci](https://docs.npmjs.com/cli/commands/npm-ci) installs exactly the lockfile |

None of these is given a dangerous flag. The gateways run with `GATEWAY_LISTEN=127.0.0.1:<port>` and never with
`GATEWAY_ALLOW_INSECURE_HTTP`.

## Environment variables

| Variable | Effect |
|---|---|
| `GATEWAY_*` | **Removed** from the gateways' environment, so local settings cannot change the result. The runner sets its own (listen address, fresh random admin key, enrollment token, signing key and metrics token, high rate limits, each profile's settings). |
| `PATH` | Must find `go` for the Go gateway, and `node` and `npm` for `dts`. |

## Output and exit codes

One line per case and gateway: `PASS|FAIL|SKIP <gateway> <profile> <case id>`, with ` :: <differences>` after a
failure, then a summary per gateway. Secrets are always printed as `<redacted>`.

| Exit code | Meaning |
|---|---|
| 0 | every selected case passed on every selected gateway (skips allowed) |
| 1 | at least one case failed |
| 2 | the suite could not run: bad `cases.json`, unknown gateway, missing toolchain or dependency, failed build, bad option |

## Examples

```bash
# Basic: every case against the Go gateway.
python3 P2P-AI-Gateways/conformance/run.py

# Common: both gateways, with a report for a pull request.
python3 P2P-AI-Gateways/conformance/run.py -g go,dts --report /tmp/conformance.json

# Advanced: work on the trust cases in a copy of the suite, keep logs, print details.
cp P2P-AI-Gateways/conformance/cases.json /tmp/cases.json   # edit it
python3 P2P-AI-Gateways/conformance/run.py --cases /tmp/cases.json --only trust --keep-logs /tmp/conf-logs -v
```

## `test_run.py`

Unit tests for the runner itself (standard library `unittest`, no gateway started): the fixture allow-list refuses
broken files (also misspelt `mock_expect`, `retry`, `mocks` and `format`), each kind of expectation fails on a wrong
answer, the check on the request a mock received, a failed "must not echo" check never prints the value, chat and
completion stream parsing, and redaction. Run them after changing `run.py`.
