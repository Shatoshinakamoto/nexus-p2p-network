# Fuzz testing

## 1. Overview

Fuzz tests feed a parser input it was never written for, and check that it neither crashes nor breaks its own
promises. The repository has fuzz tests for two components so far:

| Component | Where | Details |
|---|---|---|
| C++ distributed runtime | `P2P-AI-Distributed/CPP/runtime/fuzz/` | six libFuzzer-compatible targets (plans, frames, messages, GGUF, decompression, plan and trust files, command lines): [runtime fuzzing page](../../P2P-AI-Distributed/CPP/docs/features/fuzzing.md), [command page](../commands/runtime-fuzz-targets.md) |
| Go gateway | `P2P-AI-Gateways/Go/internal/gateway/fuzz_inputs_test.go` | five native Go fuzz tests for the untrusted JSON inputs (this page) |
| Go gateway uploads | `P2P-AI-Gateways/Go/internal/uploads/documents_fuzz_test.go` | `FuzzCheckDocument` (whole archives) and `FuzzCheckDocumentParts` (fuzzed XML parts in a valid archive) for the Office and OpenDocument check: no hang, refusal only with a fixed reason, and an accepted file has no external non-hyperlink relationship and no active content type. Run: `go test ./internal/uploads -run '^$' -fuzz '^FuzzCheckDocument$' -fuzztime 60s` |
| Go node `fs-workspace` toolkit | `P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/test/fuzz.test.mjs` | fixed-seed mutation tests of the document parsers (damaged docx, xlsx, pptx, ods, odt and HTML, XML-level and byte-level) and a reference check of the glob matcher, run by `node --test` (`FUZZ_SCALE` and `FUZZ_SEED` environment variables scale and shift them for long runs) ([text-extraction-and-search.md](text-extraction-and-search.md)) |

Not covered yet: the Python, TypeScript and Rust gateways, and the five node implementations (apart from the Go
node's document parsers above). These are tracked in
[MASTER-TODO.md](../MASTER-TODO.md) section 2.

## 2. How it works (Go gateway)

The tests use Go's built-in fuzzing (`testing.F`, Go 1.18 and later).

- Every plain `go test` runs each fuzz test's seed corpus as an ordinary test. This includes the `-race` run in
  CI and in [manual-test-procedure.md](../manual-test-procedure.md).
- `go test -fuzz` mutates the seeds with coverage guidance. When an input fails, Go saves it under
  `testdata/fuzz/<FuzzName>/`, and from then on it runs as part of the seed corpus.

| Fuzz test | Input it stands for | Checked beyond "no panic" |
|---|---|---|
| `FuzzParseChatRequest` | a client's `/v1/chat/completions`, `/api/chat` or `/api/generate` body, after `readBody` | A refusal is a 400 `invalid_request` with a fixed printable message. An accepted request has a model name of 1 to 200 bytes, messages that pass `ValidateMessages` and tools that pass `ValidateTools`. Only allow-listed generation options pass, each inside its range, re-stated in the test independently of `checkOptions`: `temperature` 0 to 2, `top_p` 0 to 1, `top_k` an integer 0 to 1000, `seed` an integer with an absolute value of at most 2^53, `num_ctx` an integer 1 to 131072, `num_predict` an integer of at least 1 (Ollama also -1 or -2), `stop` at most 16 strings of at most 200 bytes (OpenAI: 4). After `capOutput` with a cap of 4096, `num_predict` is always an integer from 1 to 4096. Attachment ids are neither empty nor repeated. Everything can be serialized for the node. |
| `FuzzPlanRequest` | an admin's `POST /v1/admin/plans` body | Parse and sign errors are printable and never internal. A signed plan passes its own validation, verifies with the plan key, fits the 16 KiB Open-frame bound, and an independent reference decoder of `P2PGPU-PLAN-V1` reads it back to the same fields. That decoder is written from the format description and shares no code with the encoder. |
| `FuzzNodeAttachMessages` | any body a node posts to `hello`, `auth`, `capabilities`, `heartbeat`, `events` or `command_result` on the node port | No status outside 200, 400, 401, 403, 404, 409, 413, 429 and 503. A 500 means a handler panicked. Every answer is a JSON object. The attached test node's session still works after every input, so no input can end it or take it over. |
| `FuzzDecodeResult` | a node's `result_gzip_b64` and `result_sha256` | A result is never larger than 8 MiB, which covers gzip bombs. When the node sent a digest, an accepted result matches it. |
| `FuzzDecodeSharedNode` | a node record and model list read back from the shared Redis registry | An accepted record passes the SSRF endpoint check again, and has a matching id, at most 256 models of under 200 bytes each, and a finite, non-negative last-seen time. |

`FuzzNodeAttachMessages` drives the real node-port handler in-process with `httptest`. Its gateway has node
attachment on, and one node is attached with a genuine hello, auth and capabilities exchange. That node's key
comes from a public TEST-ONLY seed, so the saved corpus stays valid between runs. The per-IP rate limit and the
lockout are raised in that one test so that inputs reach the message handlers. The limits themselves are tested
in `node_attach_test.go`.

## 3. How it is secure

| Threat | Control the tests check | Reference |
|---|---|---|
| A crafted body crashes a handler | the node port must never answer 500; the parsers are called directly, so a panic fails the test | CWE-248, CWE-400 |
| Internal details or input echoed in errors | refusals must be fixed printable ASCII | CWE-209, CWE-117 |
| Client-controlled options reaching nodes | only allow-listed option keys pass | CWE-20 |
| A plan the C++ workers would decode differently | independent decode of every signed plan | CWE-347 |
| Session hijack or termination from the node port | the real session token keeps working after every input | CWE-287, CWE-384 |
| Gzip bombs in node results | 8 MiB cap on every accepted result | CWE-409 |
| Tampered results | digest enforced when present | CWE-345 |
| Redis widening what the API accepts (SSRF) | endpoint check re-run on every accepted record | CWE-918 |

Fuzzing every parser of untrusted input is dynamic analysis under NIST SSDF PW.8 and SP 800-53 SA-11(8), and
supports SI-10. These tests alone do not make the gateway compliant with any of those controls.

## 4. How to use it

Run the seed corpora with the normal tests:

```sh
cd P2P-AI-Gateways/Go
go test -race ./internal/gateway
```

Fuzz one test at a time. Go allows only one `-fuzz` pattern per run.

```sh
go test ./internal/gateway -run '^$' -fuzz '^FuzzNodeAttachMessages$' -fuzztime 60s
```

- When an input fails, `go test` prints the failure and the path of the saved input under
  `internal/gateway/testdata/fuzz/`. Fix the code, keep the file (it is now a regression test) and commit it.
- `-parallel N` sets the number of fuzzing workers (default `GOMAXPROCS`).
- `-fuzzminimizetime` limits how long Go spends shrinking a failing input.
- Full list of flags: <https://pkg.go.dev/cmd/go#hdr-Testing_flags>.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go toolchain | `go 1.26.0` (from `go.mod`) | `testing.F` fuzzing, `net/http/httptest`, `crypto/ed25519` | no new module. `govulncheck ./...` was not run here (needs the vulnerability database); run it before release |

No third-party test dependency.

## 6. Limitations and known risks

- Native Go fuzzing has no sanitizer. It finds panics, hangs and broken invariants, not data races; use
  `go test -race` for those.
- The Go gateway bounds generation options since PR #45 (`GATEWAY_MAX_OUTPUT_TOKENS`, `options.go`), and
  `FuzzParseChatRequest` checks those ranges and the cap (2026-11-08). Each bound has a seed just outside it, and
  ten mutants of the bounds in `options.go` and `server.go` each make the test fail. A node-side cap is with the
  node-hardening work, so a gateway other than Go or Python, or a client that talks to a node directly, is bounded
  only by the job timeout until that lands.
- `FuzzNodeAttachMessages` raises the pre-auth limits for its own gateway. It therefore does not test those
  limits under fuzzing.
- In CI the Go fuzz tests run only with their saved examples. Since 2026-12-26 a weekly job looks for new inputs
  ([configuration/fuzz-workflow.md](../configuration/fuzz-workflow.md)); by hand:
  [commands/fuzz-all.md](../commands/fuzz-all.md).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `testing: will not fuzz, -fuzz matches more than one fuzz test` | Anchor the pattern: `-fuzz '^FuzzPlanRequest$'`. |
| `FuzzNodeAttachMessages` fails in setup with `hello = 429` | Something lowered the test's raised limits. Check `newFuzzAttach`. |
| A failure that does not reproduce | Run the saved input as part of the seeds: `go test ./internal/gateway -run '^FuzzName$/<file name>'`. |
| Disk fills during long runs | Go caches generated inputs under `$GOCACHE/fuzz`. Clear them with `go clean -fuzzcache`. |

## 8. Toolkit JavaScript parsers (PRC-B-13)

**Coverage-guided:** `fuzz/toolkit-js/` (Jazzer.js 4.0.0, libFuzzer; see its `README.md`). Five targets (paths, diff,
glob, extract, html) cover `checkRel`, `checkName`, `splitLines`, `editScript`, `unifiedHunks`, `compileGlob`,
`detect`, `extractText` (ZIP/OOXML/ODF/PDF/HTML/text), `htmlText` and `decodeText`. Run
`cd fuzz/toolkit-js && npm ci && npm run <target>` (`FUZZ_SECONDS`, default 60). Dev only, not in any shipped
package. Run 2026-12-12, 60 s each, no crash: paths 1,166,272 execs (cov 38, ft 184); diff 265,046 (cov 101, ft 571);
glob 1,242,258 (cov 73, ft 410); extract 599,388 (cov 621, ft 2382); html 422,333 (cov 106, ft 663). Dependency
check: `npm audit` 0 vulnerabilities after pinning `tar` 8.1.7 by `overrides` (2026-12-12). Not archived in
`HistoryTest/` yet.

**Fixed-seed complement:** `node --test scripts/property_fuzz_toolkit.test.mjs` is a dependency-free random-input
property fuzz (not coverage-guided). Env: `FUZZ_BUDGET_MS` (default 4000), `FUZZ_SEED` (default 1). Last run
2026-12-12: 5 pass, 0 fail.
