# Failover of a running job to another node (`GATEWAY_JOB_FAILOVER`)

Built 2026-12-12 (PRC-E-26, PRC-F-06, MASTER-TODO slice D2). Code: `P2P-AI-Gateways/Go/internal/gateway/job_failover.go`, hooks in `server.go` (`callNonStream`, `callStream`), `node_attach.go` (`answer`, `collect`), `metrics.go`. Config keys: [configuration/gateway-job-failover.md](../configuration/gateway-job-failover.md).

## 1. Overview

Before this, a chat job whose node died while it ran was handled only by accident: a non-streamed job walked on to the next planned node with no cap and no record, and a stream that had already sent text ended with a generic upstream error. With `GATEWAY_JOB_FAILOVER=on` the gateway decides on purpose, with bounds, and records what it did. Default: off.

## 2. How it works

A running job is **lost** when its attached node
- stopped heartbeating or dropped its session (collect code `unavailable`),
- sent no event for `GATEWAY_JOB_FAILOVER_STALL_SEC` seconds (`stalled`, only when that key is set), or
- ran past the job deadline (`deadline_exceeded`).

A node's own error (its model failed) is not a loss; that job failed and is not moved.

```mermaid
flowchart TD
  L[job lost on node A] --> S{text already sent to the caller?}
  S -- no: non-streamed, or stream before first chunk --> M{moves < MAX_MOVES?}
  M -- yes --> E{target B: same or higher trust, same digest, attached here?}
  E -- yes --> R[re-run from scratch on B; A's partial output is dropped]
  E -- no --> X[skip B, try next planned node]
  M -- no --> F[503 job_failover_exhausted, Retry-After 1]
  S -- yes: stream --> C[end the stream with job_moved_restart_required]
```

Design choice for streams: **no resume**. The gateway does not replay the prompt plus the already-emitted tokens as a continuation. Sampling is not reproducible across nodes, tokenisation can differ at the join, and an engine may re-tokenise replayed text, so a continuation could contradict what the caller already read. The safe, mix-free outcome is a stable end code and a restart by the caller. A stream with no output yet is simply re-run (nothing was duplicated).

What the caller sees:

| Case | Answer |
|---|---|
| Non-streamed job, moved | 200 with the surviving node's answer only |
| Non-streamed, move cap reached | 503 `job_failover_exhausted` (retryable, `Retry-After: 1`) |
| Stream lost before first chunk | re-run on another node, normal stream |
| Stream lost after text | last line `{"error": "...", "code": "job_moved_restart_required"}` (NDJSON) or `error.type` `job_moved_restart_required` (SSE); never a clean `done` |

Records: the job record (`GET /v1/jobs/{id}`) gets `"moves": N` when N > 0 (a count; never a node name). Metric `p2p_gateway_job_moves_total{outcome}` with outcomes `moved`, `exhausted`, `restart_required`, `skipped_trust`, `skipped_digest`.

Eligibility of a target (`jobMover.eligible`, checked after the first move): trust level at least that of the node that lost the job; attached to this replica; the node's reported digest for the model equals the lost node's (non-empty). The request's own plan already holds only nodes at the request's trust level and the existing pin check in `dispatchOrigin` still applies. Each node is tried once per request.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Job (and prompt) moves to a less trusted node | target trust must be >= the lost node's | CWE-284, NIST AC-4 |
| Moves to a node holding another model build | same non-empty digest, plus the catalog pin check | CWE-494 |
| Retry storms / amplification | max 2 moves, one attempt per node and request, off by default | CWE-400, NIST SC-5 |
| Duplicated or mixed output | re-run only when nothing was sent; streams with text end with a code; the dead node's partial text is never returned | CWE-754 |
| Node forges a "lost" signal | the mark is built by the gateway from collect codes, never copied from node data | CWE-345 |
| Information leak | job record holds a count, not a node | CWE-200 |
| Unknown state treated as safe | unknown digest, relayed or HTTP target: no move (fail closed) | CWE-636 |

This is a design that follows those controls; it is not a formal compliance claim.

## 4. How to use it

```bash
GATEWAY_JOB_FAILOVER=on
GATEWAY_JOB_FAILOVER_MAX_MOVES=1      # 0..2
GATEWAY_JOB_FAILOVER_STALL_SEC=60     # optional; 0 = off
```
Pin the model in the catalog (`GATEWAY_MODEL_CATALOG_FILE`) so every node must run the same digest. Clients of streams should treat `job_moved_restart_required` as "send the request again".

## 5. Dependencies

Go standard library only. No new third-party package; no CVE check needed beyond the existing module set.

## 6. Limitations and known risks

- Streams are never resumed (by design above); the caller restarts.
- Only nodes attached to this replica are move targets; relayed (other replica) and HTTP nodes are not (their digest cannot be verified here).
- A re-run repeats the work and the node-side effects of tool calls inside one job; agent runs keep their write approvals per run, and the file-to-artifact test shows one write and one artifact.
- Timing depends on `GATEWAY_HEARTBEAT_TIMEOUT_SEC` (loss is seen at the next 1 s check after it expires).
- A real two-node kill test on separate machines is PRC-E-27.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 503 `job_failover_exhausted` | cap reached; raise `..._MAX_MOVES` (max 2) or add nodes |
| Job not moved, `skipped_digest` rises | the other node reports another digest for the model; align or pin |
| Job not moved, `skipped_trust` rises | the only other nodes are at a lower trust level (intended) |
| Healthy slow node is moved | `STALL_SEC` too low for the model's first-token time |

## 8. Test evidence

`go test ./internal/gateway -run 'JobFailover|JobMover'` (`job_failover_test.go`, `job_failover_artifacts_test.go`); full `go test ./...`: [HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10](../../HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10/RUN.md).
