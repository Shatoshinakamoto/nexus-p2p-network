# Nodes: structured JSON job-log fields

Every node writes one log line when it takes a `run_inference` job and one when the job ends. From
2026-12-15 each of the five nodes (Go, Python, TypeScript, Rust, C++) writes both lines as JSON objects with the same
fields when JSON logs are on, so an operator or a log store can follow one job without parsing free text.

Before this change only Go and Python had the structured fields. TypeScript had no JSON job lines at all (its JSON
mode only made the general log JSON), and Rust and C++ emitted the ids but with no field names and no timings.

## 1. Overview

A job is accepted, then it runs on the model, then it ends. The two node lines are the node's only record of that
job. If the node is the machine that was slow or failed, the operator usually needs to know:

* which job it was (`job_id`), which gateway request it answered (`gateway_request_id`),
* who the node is and which model it ran (`peer_id`, `model_digest`),
* which stage accepted the job (`stage_id`) and a stable id for the line itself (`event_id`),
* how long each phase took, and how many tokens the model produced.

Under `--log-json` both lines are single-line JSON objects, one line per job, ready for `jq`, Loki, ELK or journald.
With the default `text` they keep their exact old format, so nothing changes for an existing log parser.

```mermaid
flowchart LR
  G[gateway] -->|run_inference + gateway_request_id| N[node]
  N -->|line 1: job_id peer_id stage_id model_digest event_id| J1[(accepted line)]
  N -->|run on the model| O[Ollama / model]
  O -->|tokens, timings| N
  N -->|line 2: same ids + duration_ms *ns tokens| J2[(ended line)]
  J1 --> S[log store]
  J2 --> S
```

The two lines share the `job_id` and the `event_id`-style context: the accepted line carries the ids the job was
created with, and the ended line repeats them so a single line can be read on its own. Only ids, status codes and
non-negative numbers are written. The prompt, the answer, a key and any secret are never in either line.

| Language | Module / function | `--log-json` switch | Config |
|---|---|---|---|
| Go | `internal/node/joblog.go`; `logJobAccepted` / `logJobEnded` | `--log-json` / `P2P_NODE_LOG_JSON` (`cmd/p2pnode/main.go` sets `JobLogJSON`) | — |
| Python | `p2pnode/joblog.py`; `accepted` / `ended` | `--log-json` / `P2P_NODE_LOG_JSON` (`p2pnode/logjson.py`, `json_enabled`) | — |
| TypeScript | `src/joblog.ts`; `logJobAccepted` / `logJobEnded` | `--log-json` (cli) / `P2P_NODE_LOG_JSON` (`src/logjson.ts`, `json_enabled`) | — |
| Rust | `src/joblog.rs` / `src/logjson.rs`; `log_accepted` / `log_ended` | `--log-json` / `P2P_NODE_LOG_JSON` (`src/main.rs` / `logjson::set_json`) | — |
| C++ | `src/joblog.cpp` / `src/logjson.cpp`; `job_accepted_json` / `job_ended_json` | `--log-json` / `P2P_NODE_LOG_JSON` (`src/main.cpp` → `p2p::set_json_logs`) | — |

## 2. How it works

```mermaid
flowchart LR
  A[node runs] --> P{json logs on?}
  P -- no --> T[plain text line]
  P -- yes --> F[fields: ids allow-listed, digest 64 hex, numbers >= 0]
  F --> J[one JSON object, single line]
  J --> W[escaped control and line separators]
```

* The node keeps the job's ids for as long as the job runs, so the ended line can repeat the accepted ids even if
  the terminal event does not carry them. The context is capped (4096 entries, and older entries are dropped) so a
  busy node cannot grow without bound.
* `event_id` is a fresh CSPRNG label, not a secret: 8 random bytes hex-encoded behind an `evt-` prefix in Go
  (`crypto/rand`), C++ (`random_bytes`), TypeScript (`node:crypto`) and Rust (`rand`), and a UUID4 truncated to 16 hex
  characters in Python. So a log search can be de-duplicated and a replay of a log cannot be mistaken for a fresh job.
* `model_digest` is the 64-hex SHA-256 digest the node was told, not a digest it computes here.
* Timing fields are non-negative milliseconds or nanoseconds, taken from the event the node posted. A missing value
  is omitted rather than written as a fake zero.
* Every value that comes from the wire goes through an allow-list: ids match
  `[A-Za-z0-9._:-]{1,64}`, the digest matches 64 hex characters, numbers are checked to be whole and non-negative.
  Anything that fails is omitted (and, for ids, rejected before it is stored). This is what stops a remote peer from
  breaking the JSON line or injecting a second one (CWE-117).
* The JSON is written with the control characters DEL (U+007F), U+2028 and U+2029 escaped as `\u007f`, ` `
  and ` `, so a value can never end the line or break a consumer's parser.

| Field | When | Type / meaning |
|---|---|---|
| `ts`, `level`, `msg` | always | Timestamp (RFC 3339, UTC), `INFO`/`WARN`/`ERROR`, and a short `msg` for humans. |
| `event_id` | both lines | Random 16-hex label for this log line, from a CSPRNG. |
| `peer_id` | both lines | The node's own id (40 lowercase hex, SHA-256 of the public key truncated). Set once at registration. |
| `job_id` | both lines | The job the line is about (32 lowercase hex). |
| `gateway_request_id` | accepted line; ended line when the job context was still there | The gateway's request id, when the gateway sent one. Go and Python keep it on the accepted line and drop the context at the end; Rust and C++ repeat it on the ended line. |
| `stage_id` | both lines | The stage that accepted the job (`run_inference` or the plan stage id), when known. |
| `model_digest` | both lines | The 64-hex digest of the model the job runs. |
| `duration_ms`, `load_duration_ns`, `prompt_eval_duration_ns`, `eval_duration_ns`, `tokens` | ended line | Wall time in ms and the phase timings in ns and the token count, all non-negative integers. Go, Python, TypeScript and Rust always write `duration_ms` (Rust saturating at 0); C++ omits it when it is not greater than 0. |

Example (JSON, one line, wrapped here):
```json
{"ts":"2026-12-15T19:27:03.100Z","level":"INFO","msg":"job accepted","event_id":"4f2c1a9b7d0e6c31","peer_id":"d5cacbd3b29bda9aac840915b6648874fd07da3f","job_id":"9a1f0c2e7d3b4855a6c1f0e2d3b4c5d6","gateway_request_id":"req-16hex","stage_id":"run_inference","model_digest":"3f0e1c9a7b2d4e5f60718293a4b5c6d7e8f9012a3b4c5d6e7f8091a2b3c4d5e6"}
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Secrets or prompt/answer content in logs | Only ids, codes, a model digest and non-negative numbers are written. Bodies, prompts, answers and credentials never reach the job log. Tests assert `SECRET` never appears. | CWE-532, CWE-359, NIST AU-9 |
| Log injection: a remote peer writes extra keys, breaks JSON, or ends the line | Every id is allow-listed before it is stored or written; the digest is 64 hex; numbers are non-negative integers; JSON is re-serialized by the language's own encoder, so a value cannot add or rename a key; DEL, U+2028 and U+2029 are escaped. | CWE-117, CWE-91; OWASP ASVS V7.4 |
| Unbounded memory on a busy node | Per-job context capped at 4096 entries; a job that never ends leaves at most one entry, and a restart resets it. | CWE-400 |
| Log flooding | The lines are written only for jobs, which the gateway rate-limits and the node admits; a node already rejecting jobs does not log them. | CWE-779, NIST SC-6 |
| Wrong or missing id used for an audit trail | The node writes its own `peer_id` from registration, never from the request, and repeats the accepted ids on the ended line so a line is self-contained. | NIST AU-3 (correct source of each record) |
| Replay of a log line as a new job | `event_id` is random per line and not used for authorization; the job id itself is the gateway's. A log replay does not change node state. | NIST AU-10 (audit trail integrity) |

Following these references does not by itself make the project compliant; that needs an assessment.

## 4. How to use it

1. Start a node with JSON logs on. Every node takes `--log-json` or `P2P_NODE_LOG_JSON=1` (exactly the string `1`):

   ```bash
   # any node, by flag
   p2pnode --config node.json --log-json
   # any node, by environment variable
   P2P_NODE_LOG_JSON=1 p2pnode --config node.json
   ```

2. Watch one job. With JSON, filter on the job id:

   ```bash
   p2pnode --config node.json --log-json 2>&1 | jq -c 'select(.job_id=="9a1f0c2e7d3b4855a6c1f0e2d3b4c5d6")'
   ```

   You get the accepted line (ids and stage) and the ended line (the same ids plus timings and token count).

3. Trace it back to the gateway: `gateway_request_id` is the gateway's `X-Request-Id`, so the gateway access line and
   the node line carry the same value (see [gateway-structured-logs.md](gateway-structured-logs.md) section 2).

4. Keep the logs per your retention policy (NIST AU-11) and restrict who can read them: they contain peer ids, model
   digests and sometimes a gateway request id, but never content.

Without the switch nothing changes: the plain-text lines are exactly the old ones, and the shared conformance
vectors (`spec/vectors.json`, `job_log_vectors_and_lines`) still pass in all five languages.

## 5. Dependencies

No new package in any language. TypeScript uses Node's built-in `node:crypto` (`randomBytes`) and `JSON.stringify`;
Rust uses `serde_json` and `rand` (OS CSPRNG), both already in `Cargo.lock`; C++ uses nlohmann/json, monocypher and
httplib, already in the build; Go and Python use their standard libraries. Nothing was added, so nothing new to check
for CVEs. Live scans (`npm audit`, `cargo audit`, `govulncheck`) were not run for this documentation-only change; the
underlying dependencies were already in use before PRC-H-02.

## 6. Limitations and known risks

* The timings come from the terminal event the node posts. A backend that reports no timings leaves those fields
  out rather than writing `0`; only `duration_ms` is computed by the node itself (and, in C++, omitted when it is not
greater than 0).
* The per-job context is in memory and capped at 4096 entries. On a node that accepts jobs faster than it can end
  them, older entries are dropped and an ended line would fall back to the ids in the terminal event; the job itself
  is unaffected.
* JSON logs go to stderr with the rest of the node's logs. They are not structured in the sense of a log shipper
  (no key/value index), so use `jq` or the log store's JSON parser.
* `peer_id` is the node's own id as registered with a gateway; a node that restarts with a new identity changes the
  id, so join on `job_id`/`gateway_request_id` across a restart if that matters.
* This page covers the job lines only. Other node messages (node attach, errors, discovery) follow each language's
  existing JSON mode, and the gateway page lists what each gateway emits.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Lines are plain text | `--log-json` / `P2P_NODE_LOG_JSON` not set, or the JSON block is disabled in the config | Start with the switch on; check it is not overridden by the config |
| No `job accepted` line | The job was refused before the node accepted it (resource admission, unknown model), or the job was not a `run_inference` | Check the node's other lines and the gateway's access line |
| `job_id` missing from the ended line | The terminal event did not carry it and the job context had already been dropped (capped) | Look at the accepted line; the job itself was fine |
| `jq` reports "Invalid numeric literal" | A line from an older binary, or a value with a control character that the new encoder did not escape | Upgrade the node; old lines are not valid JSON by design |
| `peer_id` differs from the gateway's list | The node restarted with a new identity key | Check `node.json`; the id comes from the node key, not the config |

Test evidence: [HistoryTest/runs/2026-12-15_192703Z_node-json-joblog_c287d86/RUN.md](../../HistoryTest/runs/2026-12-15_192703Z_node-json-joblog_c287d86/RUN.md)
— TS 4/4, Rust joblog 3/3, C++ 157/157, verdict pass.