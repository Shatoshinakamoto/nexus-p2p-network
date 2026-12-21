# Benchmark queue: durable first-in-first-out jobs for opt-in providers (NBS-15)

Status: **built 2026-12-21**, opt-in (`GATEWAY_BENCH=on`, default off). Plan: nexus-engine
`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md` (NBS-15); this repo's rows: [NETWORK-BENCHMARK-SCORING](../roadmap/NETWORK-BENCHMARK-SCORING.md).
Code: `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`, tests `bench_queue_test.go`.

## 1. Overview

Every model posted to the community catalog should be benchmarked by providers who opt in. The owner asked
(2026-12-21) for a queue that **persists until each job finishes, in the order the models were posted**, and for
jobs to go **only to peers with enough storage and memory**. This feature is that queue on a gateway: submitters
(people, or the scheduler for automatic catalog jobs, NBS-16) add jobs; providers claim the oldest shard they can run,
keep it alive with heartbeats, and submit a result digest. Scores themselves are computed elsewhere from signed
result records (nexus-engine `nexus-bench`); the gateway is never a trust anchor for a score.

## 2. How it works

```mermaid
sequenceDiagram
  participant S as submitter key
  participant G as gateway (bench_queue.go)
  participant P as provider key
  S->>G: POST /v1/bench/jobs {model_cid, suite, tier, shards, needs}
  G-->>S: 201 job + signed receipt (order_at, seq), position, ETA
  P->>G: POST /v1/bench/claim {caps: disk_mb, ram_mb, vram_mb, modalities}
  G-->>P: oldest queued shard that fits + lease_token (or 204)
  P->>G: POST /v1/bench/leases/heartbeat {job, shard, lease_token}
  P->>G: POST /v1/bench/leases/submit {..., result_sha256, result_bytes}
  S->>G: GET /v1/bench/jobs/{id} -> state submitted
```

- **Order.** Each job has an order time and a sequence number. For a job posted through the API the order time is the
  gateway's receipt time; for automatic jobs, the scheduler (NBS-16) passes the model's catalog posting time, so a model
  posted earlier is benchmarked earlier even if its job was created later. Claims always hand out the first queued shard
  in (order time, sequence, shard index) order.
- **Original place.** A lease that is released or expires puts the shard back where it was: the position is the job's
  order key, never the time it was re-queued. Per-key caps refuse new jobs and never move earlier ones.
- **Idempotent jobs.** The job id is SHA-256 of (key id, model CID, suite, tier, optional `request_id`). Posting the
  same request again returns the same job (200) instead of queueing twice. Use a new `request_id` to re-run.
- **Signed receipts.** The answer carries a receipt: Ed25519 over
  `NEXUS-BENCH-RECEIPT-v1\0gateway=..\njob=..\nkey=..\nmodel=..\nsuite=..\ntier=..\nshards=..\norder_at=..\nseq=..\n`
  with the queue's public key, so a submitter can prove its place (`VerifyBenchReceipt`).
- **Fit before claim.** A job states what one shard needs (`disk_mb`, `ram_mb`, `vram_mb`, `modality`); a claim states
  the provider's free resources. A shard is offered only when every need is covered. The provider client (NBS-17) also
  checks this itself before claiming and runs each job in a workspace it deletes afterwards.
- **States.** Shard: `queued -> leased -> running (after the first heartbeat) -> submitted`. Job: `queued`, `running`,
  `submitted` (all shards in; verification, NBS-18, moves it on), `cancelled`.
- **Position and ETA.** `position` is the number of unfinished shards of jobs ahead. `eta_s` is position x mean
  shard time (last 50 shards) / providers seen in the last 10 minutes, given only after 3 measured shards.
- **Durability.** With `GATEWAY_BENCH_QUEUE_FILE` every change is one JSON line, appended and fsynced before the
  answer. Each line has a counter `n`, the SHA-256 of the previous line (`prev`) and an Ed25519 signature with the queue
  key over `NEXUS-BENCH-QUEUE-LOG-v1\0` + the line without its signature. At start the file is replayed. Heartbeats are
  not written; every lease restored from the file gets a fresh lease period, so a restart never costs a provider its
  shard.

### Routes (all need a `user` or `admin` key)

| Method and path | Who | What |
|---|---|---|
| `POST /v1/bench/jobs` | any key | Queue a job. Body: `model_cid` (CIDv1 base32 or CIDv0), `suite` (`[a-z0-9-]`, 1-64), `tier` (`quick`\|`standard`\|`full`, default quick), `shards` (1-256, default 1), `needs` {`disk_mb`, `ram_mb`, `vram_mb`, `modality`}, optional `request_id`. 201 new, 200 existing |
| `GET /v1/bench/jobs` | owner | Your newest 100 jobs |
| `GET /v1/bench/jobs/{id}` | owner or full admin | State, shard states, position, ETA, receipt |
| `DELETE /v1/bench/jobs/{id}` | owner or full admin | Cancel; running leases end (409 `lease_lost`) |
| `POST /v1/bench/claim` | any key except the job's submitter | Body `caps` {`disk_mb`, `ram_mb`, `vram_mb`, `modalities`[]}. 200 lease or 204 nothing fits |
| `POST /v1/bench/leases/heartbeat` | lease holder | Extends the lease |
| `POST /v1/bench/leases/release` | lease holder | Gives the shard back at its original place |
| `POST /v1/bench/leases/submit` | lease holder | `result_sha256` (64 hex) + `result_bytes` (1 B..1 TiB); optional `result_b64` (the record itself, ≤ 1 MiB, needs `GATEWAY_BENCH_RESULTS_DIR`; bytes must match the digest) |
| `GET /v1/bench/jobs/{id}/shards/{n}/result` | owner or full admin | The stored result record of a submitted shard |
| `GET /v1/bench/queue` | any key | Counts by state, queued shards, mean shard time (no key ids) |

Modalities: `text`, `vision`, `image`, `video`, `audio`, `retrieval`, `omni`.

### Provider client

[`p2pbench`](../commands/p2pbench.md) (NBS-17) is the provider side: it measures free disk above a floor and available
RAM before each claim, re-checks the shard's needs locally, runs the operator's runner in a `nexus-bench-<hex>` workspace
(0700) with a minimal environment, keeps the lease alive, submits, and deletes the workspace on every path (and sweeps
left-over workspaces at start).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone jumps the queue | Order comes only from the gateway's signed receipt (or the catalog's posting time from the scheduler); receipts verify against the queue key; caps never reorder | CWE-345, NIST AU-10 |
| A submitter benchmarks its own model | The submitting key never gets a shard of its own job | CWE-345 |
| Lost jobs on crash or restart | fsync before answering; replay on start; leases restored with a fresh period | NIST AU-9, CP-10 |
| Edited, reordered or removed log lines | Hash chain + per-line signature; any failure makes every route answer 503 and leaves the file untouched | NIST AU-10, CWE-636 |
| Stolen or guessed lease | 32-byte lease tokens from crypto/rand, bound to the holder key, compared in constant time; only their SHA-256 is stored | CWE-330, CWE-208, CWE-312 |
| Reading or cancelling someone else's job | Owner-only (or full admin); others get the same 404 as for a missing job | CWE-639, CWE-204 |
| Flooding | Live jobs per key (default 50), 4 leases per provider key, 100,000 live jobs, 512 MiB file cap (new jobs refused, none dropped), request body limit | CWE-400, CWE-770 |
| Hostile bodies | Strict key allow-lists, patterns for CIDs/suites/ids, whole-number ranges; replayed lines re-checked the same way | CWE-20, CWE-502 |
| Data leaks | Public summary has counts only; logs carry key ids, job ids and counts only; result bundles stay off the gateway (only a digest) | CWE-200, CWE-532, CWE-117 |
| Wrong host for a job | Claims must cover disk, RAM, VRAM and modality | owner rule 2026-12-21 |

Keys: the queue key (`GATEWAY_BENCH_KEY_FILE`, 64-hex Ed25519 seed, mode 0600, created when missing) signs only
receipts and log lines; use its own file (NIST SP 800-57 key separation). Without a key file an ephemeral key is used
and receipts verify only while the process runs (development only; a queue file requires a key file).

## 4. How to use it

```sh
export GATEWAY_BENCH=on
export GATEWAY_BENCH_QUEUE_FILE=/data/bench-queue.jsonl   # absolute path, kept 0600
export GATEWAY_BENCH_KEY_FILE=/data/bench-queue-key.hex   # created on first start, keep it with the queue file
# optional: GATEWAY_BENCH_MAX_JOBS_PER_KEY=50  GATEWAY_BENCH_LEASE_SEC=600
```

```sh
# Submit (a model posted to the catalog, GSM8K, 2 shards)
curl -s -H "Authorization: Bearer $KEY" -d '{"model_cid":"bafy...","suite":"gsm8k","shards":2,
  "needs":{"disk_mb":2000,"ram_mb":4000,"modality":"text"}}' https://gw.example/v1/bench/jobs
# Provider: claim, heartbeat, submit
curl -s -H "Authorization: Bearer $PKEY" -d '{"caps":{"disk_mb":200000,"ram_mb":32000,"modalities":["text"]}}' \
  https://gw.example/v1/bench/claim
curl -s -H "Authorization: Bearer $PKEY" -d '{"job":"bj_...","shard":0,"lease_token":"..."}' \
  https://gw.example/v1/bench/leases/heartbeat
curl -s -H "Authorization: Bearer $PKEY" -d '{"job":"bj_...","shard":0,"lease_token":"...",
  "result_sha256":"<sha256 of the signed result bundle>","result_bytes":5321}' https://gw.example/v1/bench/leases/submit
```

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/sha256`, `crypto/rand`, `encoding/json`, `bufio`). No new
module; `go.mod` unchanged (checked 2026-12-21).

## 6. Limitations and known risks

- One gateway only: the shared Redis stream across replicas and federation of queues (NBS-27) are later rows.
- The file only grows; at 512 MiB new jobs are refused until an operator compacts it (compaction is a later row).
- Removing lines from the END of the file is not detectable from the file alone (a chain has no end marker); keep
  backups and compare the newest receipts you handed out.
- `needs` and `caps` are self-stated until NBS-16 derives needs from model and pack sizes and checks signed adverts.
- Verification (`verifying`, `done`, re-runs, strikes) is NBS-18; for now a job ends at `submitted`.
- A shard that crashes every provider is retried forever (it never drops); quarantine comes with NBS-18.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Every `/v1/bench/` route answers 404 | `GATEWAY_BENCH` is off |
| Every route answers 503 | The queue file or key did not load: see the `bench:` log line (link, chain broken, signature does not verify, unreadable). Restore the file from backup or the matching key; the file is never written over |
| Start fails with "needs GATEWAY_BENCH_KEY_FILE" | A queue file needs a durable key |
| 204 from `/v1/bench/claim` | Nothing fits your caps, or every queued job is your own |
| 409 `lease_lost` | The lease expired, was released or the job was cancelled; claim again |
| 429 on submit | Your key has the most unfinished jobs allowed |

## 8. Test evidence

`go test ./internal/gateway -run TestBench` (7 tests): strict bodies, idempotent signed receipts, owner-only views,
FIFO, own-job refusal, resource fit, original place after release and expiry, caps, cancel, restart replay, and
edited / reordered / removed / foreign-key files failing closed. Run record:
[`HistoryTest/runs/2026-12-21_112027Z_gateway_a3b52ec`](../../HistoryTest/runs/2026-12-21_112027Z_gateway_a3b52ec/RUN.md)
(7/7 with `-race`; the full Go job log is attached; one unrelated timing test timed out once under CPU load and
passed 3/3 alone).
