# Benchmark queue: durable first-in-first-out jobs for opt-in providers (NBS-15, NBS-16, NBS-18, NBS-39)

Status: **built 2026-12-21** (NBS-15 queue, NBS-16 scheduler), NBS-18 verification built 2026-12-22, opt-in (`GATEWAY_BENCH=on`, default off). Plan: nexus-engine
`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md` (NBS-15); this repo's rows: [NETWORK-BENCHMARK-SCORING](../roadmap/NETWORK-BENCHMARK-SCORING.md).
Code: `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`, `bench_sched.go` (NBS-16) and `bench_verify.go` (NBS-18),
tests `bench_queue_test.go`, `bench_sched_test.go` and `bench_verify_test.go`.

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
  shard. A write that fails half way (a full disk) is taken back, so the next line does not start inside the torn one.
  Each line is written under a lock on the file, and only when the file still has the length that this gateway left. If
  another program has written to it, for example a second gateway that was started before the first one had ended, the
  gateway writes nothing more and answers 503 until a restart. The other one goes on, and the file stays readable.
- **Slow clients.** The gateway reads the whole request before it takes the queue's lock, and sends the answer after it
  has given the lock back. A client that sends or reads slowly holds up nobody but itself.
- **Stop.** The gateway closes the file last, after the requests in flight have ended: they have five seconds, then their
  connections are closed. A change that comes later gets 503 "the gateway is stopping" and is not kept: a queue with a
  file never goes on in memory only.

### Routes (all need a `user` or `admin` key)

| Method and path | Who | What |
|---|---|---|
| `POST /v1/bench/jobs` | any key | Queue a job. Body: `model_cid` (CIDv1 base32 or CIDv0), `suite` (`[a-z0-9-]`, 1-64), `tier` (`quick`\|`standard`\|`full`, default quick), `shards` (1-256; when absent: Quick 1, Standard/Full with `items` ceil(items / `GATEWAY_BENCH_SHARD_ITEMS`), else Standard 4 and Full 16 — NBS-16 auto-sharding), `items` (optional suite item count, 1-10,000,000), `needs` {`disk_mb`, `ram_mb`, `vram_mb`, `modality`}, optional `request_id`. 201 new, 200 existing |
| `GET /v1/bench/jobs` | owner | Your newest 100 jobs |
| `GET /v1/bench/jobs/{id}` | owner or full admin | State, shard states, position, ETA, receipt |
| `DELETE /v1/bench/jobs/{id}` | owner or full admin | Cancel; running leases end (409 `lease_lost`) |
| `POST /v1/bench/claim` | any key except the job's submitter | Body `caps` {`disk_mb`, `ram_mb`, `vram_mb`, `modalities`[]}. 200 lease or 204 nothing fits |
| `POST /v1/bench/leases/heartbeat` | lease holder | Extends the lease |
| `POST /v1/bench/leases/release` | lease holder | Gives the shard back at its original place. Optional `refused: true`: this provider will never run the job, so it is not offered the job again (until the gateway restarts) |
| `POST /v1/bench/leases/submit` | lease holder | `result_sha256` (64 hex) + `result_bytes` (1 B..1 TiB); optional `result_b64` (the record itself, ≤ 1 MiB, needs `GATEWAY_BENCH_RESULTS_DIR`; bytes must match the digest). With `upload_required` the record is needed and must verify and name the job's model and suite; 400 otherwise, and the lease goes on |
| `GET /v1/bench/jobs/{id}/shards/{n}/result` | owner or full admin | The stored result record of a submitted shard |
| `GET /v1/bench/log` | full admin | NBS-19: signed queue log pages for an off-site replica (below) |
| `GET /v1/bench/queue` | any key | Counts by state, queued shards, mean shard time (no key ids) |
| `POST /v1/bench/adverts` | any key | NBS-16: `{advert, signature}` signed capability advert (below). `GET` shows your own advert and your key id |
| `POST /v1/bench/auto` | full admin | NBS-16: automatic Quick jobs for a catalog item (the community hub, CSH-14, calls the same path in-process when a `model` package is listed, see [community-hub.md](community-hub.md)): `model_cid`, `publisher_key_id`, `posted_at` (Unix ms, within the last year), `model_bytes`, `modality`, optional `suites` (1-16) |

`POST /v1/bench/claim` also takes `caps.slots` (1-4, default 4): how many shards this provider runs at once.

### Scheduler (NBS-16)

**Random assignment** (`GATEWAY_BENCH_ASSIGN=random`, the default). The queue order does not change: shards are
still handed out in (order time, sequence, shard) order. What is random is *who* runs each one. When a provider claims
and the oldest shard it fits has no live offer, the gateway draws one provider with `crypto/rand` from: the caller,
plus every other provider that asked for work in the last 6 minutes, fits the shard, is not the submitter, did not list
the model in this gateway's hub or sign its listing, has a free slot and has not already let an offer for this shard
lapse. If the draw names someone else, that provider holds an offer for 90 seconds and the caller moves on to the next
shard. An offer that lapses is drawn again without that provider. Offers live in memory only; after a restart shards are
simply drawn again. `fifo` keeps the NBS-15 behaviour (whoever asks first), for single-provider set-ups and tests.

**Signed capability adverts.** A provider signs what it can run with its result-signing Ed25519 key (the key
`nexus-bench sign-result` uses, `bench-ed25519.pk8`):

```
NEXUS-BENCH-ADVERT-v1\0key_id=<api key id>
node_public_key=<64 hex>
disk_mb=<n>
ram_mb=<n>
vram_mb=<n>
modalities=<sorted, comma-separated>
slots=<1-4>
issued_at=<unix s>
expires_at=<unix s>
```

The gateway checks the key id is the posting key, `issued_at` is within 5 minutes of its clock, the advert lives at
most 24 hours, and the signature. A claim is then bounded by the advert (the smaller of each number, modalities in
both), the lease is bound to the node key (written to the signed queue log as `node`), and an uploaded result record
is accepted only if it names the job's model and its `sig.public_key` is that node key.
`GATEWAY_BENCH_ADVERTS=required` refuses claims (403 `advert_required`) until a provider has a live advert.
Shared vector: `internal/gateway/testdata/bench-advert-vector.json` (copied to `P2P-AI-Nodes/Go/internal/benchprov/testdata/`).

**Automatic Quick jobs.** The community hub does this by itself when somebody lists a `model` package
([community-hub.md](community-hub.md)); for another catalog the operator calls `POST /v1/bench/auto` with a full admin
key. Each Quick suite of the modality becomes a one-shard job of the API key that listed the model (it can watch and
cancel the jobs and never grades them), ordered by the time of the listing, so models are benchmarked in the order they
were posted. Listing the same package again joins the same jobs. Needs are derived:

| Need | Formula |
|---|---|
| `disk_mb` | model size in MiB + 256 (pack) + scratch for the modality (text/retrieval 512, vision 1024, audio 2048, image 4096, video/omni 16384) |
| `ram_mb` | model size in MiB × 1.25 + 1024 |
| `vram_mb` | 0 (Quick shards may run on CPU, so GPU hosts qualify too) |

Quick suites with a runner today: text = `gsm8k`, `math-500`, `bbh`, `mmlu-pro`, `ifeval` (nexus-engine
`scripts/bench/nbs_adapters.py`). Other modalities are answered under `skipped` until their adapters exist (NBS-5..11),
unless the caller names `suites`.

Modalities: `text`, `vision`, `image`, `video`, `audio`, `retrieval`, `omni`.

### Verification (NBS-18)

Off by default (`GATEWAY_BENCH_VERIFY_PERMILLE=0`: a job ends at `submitted`, as before). With a share set (the plan
suggests 100-200, that is 10-20 %), a verified job needs result records, so `GATEWAY_BENCH_RESULTS_DIR` must be set and
every lease of such a job carries `upload_required: true`.

```mermaid
flowchart LR
  P[primary shard submitted] -->|crypto/rand < permille| R[check by a second provider]
  P -->|otherwise| U[unsampled]
  R -->|same test, items agree| V[verified: both credited]
  R -->|disagree, or another test| T[run by a third provider]
  T -->|agrees with the first run| V2[verified: these two credited]
  T -->|agrees with the check| C[corrected: these two credited, the check's record stands]
  T -->|agrees with neither| N[needs_attention]
```

- **Re-runs look ordinary.** A re-run or tie-break is a new shard of the same job that runs the same item slice (the
  lease names `item_shard` / `item_shards`; `p2pbench` passes them to the runner as `NEXUS_BENCH_SHARD` /
  `NEXUS_BENCH_SHARDS`). The lease does not say it is a check. It never goes to the submitter or to any key that
  already ran that slice.
- **Only runs of the same test are compared.** That is: same model, benchmark, benchmark version, item data
  (`data_sha256`), settings (`config`) and number of items, the rule of the network without a server too
  ([benchmark-swarm-work.md](benchmark-swarm-work.md)). A run with another seed asks partly other questions, and
  another version of the runner may count answers differently, so neither says anything about the first run.
- **Tolerance.** Two such records agree when at least `GATEWAY_BENCH_VERIFY_TOLERANCE` permille (default 950, the
  plan's 95 %) of their `item_scores_micro` values are equal.
- **Two of three decide.** The two runs that agree are credited and one of their records stands. The third provider
  gets a strike only if it ran the same test and got other answers. Another test, or a record that this gateway has
  lost, is no fault. There is never a fourth run.
- **States.** A job is `verifying` while a check is open, then `done`, or `needs_attention` when some slice has no two
  agreeing records. Nothing is dropped: every record stays under its digest.
- **Who is asked first.** The gateway remembers with which settings each provider last ran a benchmark (in memory, at
  most 64 benchmarks per key). A check goes to a provider with the settings of the first run, and the other shards of a
  job to one with the settings of its newest shard, because only shards with equal settings make up one score. A
  provider that is not known yet counts as fitting. After 24 hours anyone may take the shard.
- **Calibration jobs.** A full admin posts a reference record (`POST /v1/bench/calibrations` with `model_cid`,
  `suite`, `needs`, `reference_b64`); it becomes a one-shard job that looks like any other. The reference must be a
  signed record that verifies and has item scores. A run of the same test that agrees earns a credit, one that does not
  earns a strike; a run with other settings ends in `needs_attention` without either, so make the reference with the
  settings your providers use. The same reference is queued once (request id `calib-<digest>`).
- **Strikes, quarantine, credits.** `GATEWAY_BENCH_MAX_STRIKES` (default 3) strikes quarantine a key: its claims get
  403 `quarantined` until a full admin calls `POST /v1/bench/providers/{key_id}/reinstate`. Each provider earns one
  credit per shard confirmed by another provider or a reference. `GET /v1/bench/providers/me` shows your own
  standing; `GET /v1/bench/providers` (full admin) lists every key with credits or strikes.
- **Audit.** Every decision (re-run, verdict, strike, credit, reinstatement) is a signed, hash-chained line in the
  queue log, replayed at start, so standing survives restarts.
- **Job view.** `verification` gives counts by verdict, the number of re-runs, whether it is a calibration, and for
  each primary slice the digest of the record that stands.

### Credits for checked work (NBS-18 follow-up)

With `GATEWAY_BENCH_CREDIT_TOKENS` > 0 (and `GATEWAY_CREDITS=on`, verification on), every shard the gateway confirms
books that many tokens of **pending** credit to each confirming provider key in the contributor ledger
([contributor-credits.md](contributor-credits.md)): both keys of a `verified` shard, the agreeing keys of a tie-break,
the agreeing keys of a `corrected` shard, and the provider of a `calibration_ok` job. The entry is pending under the
pseudo node `bench:<key id>`, so a strike against that key (lost tie-break, failed calibration) voids only its pending
benchmark credit. Bookings happen only for live verdicts; replaying the queue file at start-up books nothing again.
The key sees the total under `credits.bench` in `GET /v1/usage`. Code `bench_credits.go`, tests
`bench_credits_test.go`, run [2026-12-22_070456Z_gateway_8367098](../../HistoryTest/runs/2026-12-22_070456Z_gateway_8367098/RUN.md).

### Federation (NBS-27)

Trusted members of a federation exchange their signed result records, so a model benchmarked through one gateway is
scored on the others without running the suite again (`bench_federation.go`, same shape as the community hub's
CSH-15 federation):

```mermaid
sequenceDiagram
  participant A as Member A (share)
  participant H as Federation hub (bench_v1)
  participant B as Member B (accept)
  A->>H: POST /v1/member/bench {accept, records[]} (every 10 min, 8 records)
  H->>H: verify each record, from = m-<A's member id>
  H-->>B: signed command fed_bench_records {from, records[]}
  B->>B: verify again, keep in memory (never re-shared)
  Note over B: GET /v1/bench/federated, /v1/bench/federated/{sha256}
```

- **One queue for the federation.** The gateways can also work on each other's waiting jobs
  ([below](#one-queue-across-a-federation-nbs-27)).
- **What is sent.** The stored record of each primary shard of a finished job (not calibrations) whose verdict is not
  `pending`, `disputed`, `needs_attention` or `calibration_failed`; a `corrected` shard sends the agreeing re-run's
  record. Records that are not valid signed `nexus-bench-result-v1` records (or are over 256 KiB) are never sent.
- **Checks.** `sharepkg.VerifyBenchResult` (Go reader of the Rust record: canonical form, exact keys, Ed25519 or
  Ed25519 + ML-DSA-65 with domain `nexus-bench-result-v1`, `NEXUS_REQUIRE_PQ`) at the sender, the hub and the
  receiver. The receiver lists who produced a record (`producer_key`) and which member it came from (`from`); scoring
  still happens in `nexus-bench`, which decides N1/N2 from the producer keys.
- **Switches.** `GATEWAY_BENCH_FEDERATION` (off|share|accept|both) on members, `GATEWAY_BENCH_FEDERATION_HUB=on` on
  the hub ([nexus-fabric.md](../configuration/nexus-fabric.md)).

### One queue across a federation (NBS-27)

The gateways of a [federation](federation-hub.md) can share their waiting work, so a benchmark posted at a busy gateway
is run by the providers of another one. There is no central queue: every gateway keeps its own, and they tell each
other through signed records, the same ones that [peers without a gateway](benchmark-swarm-work.md) use. The hub only
keeps those records and passes them on. Without the hub every gateway goes on with its own jobs.

```mermaid
sequenceDiagram
  participant A as Gateway A
  participant H as Hub (GATEWAY_BENCH_FEDERATION_HUB=queue)
  participant B as Gateway B
  Note over A: a job has waited GATEWAY_BENCH_SWARM_OFFER_MIN minutes
  A->>H: POST /v1/member/bench/sync {signed job, claims, part records, results}
  B->>H: POST /v1/member/bench/sync
  H-->>B: the records of A
  Note over B: queues the job at A's posting time; its providers run shards nobody has claimed
  B->>H: claim, part record, result
  H-->>A: the records of B
  Note over A: verifies them and finishes the shard
```

**Settings.**

| Gateway | Settings |
|---|---|
| Hub | `GATEWAY_FEDERATION_HUB=on`, `GATEWAY_BENCH_FEDERATION_HUB=queue` |
| Each member | `GATEWAY_FEDERATION=on` (with a hub that you chose, not one found by itself), `GATEWAY_MAX_BODY_BYTES` of at least 1048576, `GATEWAY_BENCH=on`, `GATEWAY_BENCH_KEY_FILE`, `GATEWAY_BENCH_RESULTS_DIR`, `GATEWAY_HUB=on`, `GATEWAY_BENCH_SWARM=both`, `GATEWAY_BENCH_SWARM_URL=federation`, `GATEWAY_BENCH_SWARM_POLL_SEC=15` |
| Member that runs the jobs of others | `GATEWAY_BENCH_SWARM_JOBS=accept` |
| Member whose jobs others may run | `GATEWAY_BENCH_SWARM_OFFER_MIN=1` (minutes), `GATEWAY_BENCH_SWARM_PACKS=gsm8k=<pack id>,...` |

The hub can take part with the same settings as a member; it then works on its own store. `GATEWAY_HUB_FEDERATION=both`
is useful, so that a gateway also knows the models that others list. A gateway runs a job of another one only for a
model that its own hub knows as a model. No witnesses are needed, and no list of submitters or providers: the hub's
operator decides with the trust level. `GATEWAY_BENCH_SWARM_JOB_KEYS` and `GATEWAY_BENCH_SWARM_PROVIDERS` can narrow it
further. A gateway works with a federation or with a `nexus-runtime`, not with both.

**Rules.**

- **Order.** A job takes the place in the other queues that it has at home, by the time at which it was posted.
- **Own providers first.** A lease already carries the signed job, so their claims and part records exist from the
  beginning. Nothing leaves the gateway before the job has waited.
- **No shard twice.** A claimed shard is left alone while the claim lasts (at most an hour). When two gateways began
  one shard at the same moment, the rule of the network picks one, and the other takes its shard back unless its
  provider has worked for 10 minutes.
- **Checks across gateways.** A run that waits for a check is told as its part record alone. The answers follow when a
  second run of the same items has been stated, so nobody can copy them. So a gateway with one provider gets its runs
  checked by another one. A run whose answers never arrive is waited for 30 minutes.
- **Ends.** An accepted job is cancelled 30 days after it was posted. When the operator of the hub ends the trust in a
  gateway, its records leave the hub, and its jobs rest at the others (`paused` in `GET /v1/bench/jobs?all=true`,
  `jobs_paused` in `GET /v1/bench/swarm`).
- **Limits.** Each other gateway has at most `GATEWAY_BENCH_MAX_JOBS_PER_KEY` unfinished jobs here (default 50); the
  rest wait. The hub keeps at most 32 MiB of records per gateway and 128 MiB in all.

**Threats and controls.** Only approved members at trust `trusted` take part, checked at every call (NIST AC-3,
CWE-285). Every record is verified at the hub and again at each gateway, and the hub's answer is signed and bound to the
request (CWE-345, CWE-347, CWE-294). Who brought a record comes from the member's session, never from the record
(CWE-807). Records and calls are capped per member (CWE-770). Providers of another gateway count here, so trust in a
gateway is trust in its providers and in its clock.

**Limits and risks.**

- A job that was shared can't be taken back: cancelling ends it at home, but others may finish it.
- Two equal jobs posted at two gateways may both be run.
- A claim can be lost when a gateway restarts before it has handed it on; a run longer than two hours is no longer
  protected by claims. Then a shard may be run twice.
- A run drawn for a check waits until a second provider of the federation has run the shard. With only one provider in
  the whole federation, set the check rate to 0.
- Jobs of the Hugging Face API and jobs without a pack stay at home. A hub that is also a member of another hub keeps its
  own store.
- The way from a member to the hub rests on TLS and the member's session.

| `last_error` in `GET /v1/bench/swarm` | Meaning |
|---|---|
| `not_connected` | The link to the hub is not up (yet) |
| `hub_has_no_queue` | The hub does not have `GATEWAY_BENCH_FEDERATION_HUB=queue` |
| `not_trusted` | The hub's operator did not give this gateway the level `trusted` |
| `hub_busy`, `hub_unreachable`, `out_of_time`, `sync_unfinished` | Tried again in the next round |
| `hub_refused`, `bad_hub_answer`, `hub_answer_too_large` | The hub's answer is not what this gateway expects; compare the versions |

Check: [nbs-fed-queue-e2e](../commands/nbs-fed-queue-e2e.md) runs a hub, two gateways and a real model:
[225415Z](../../HistoryTest/runs/2026-12-26_225415Z_bench_fdd7d95/RUN.md) passed; [225416Z](../../HistoryTest/runs/2026-12-26_225416Z_bench_fdd7d95/RUN.md) failed once without a found cause.

`jobs_waiting` counts accepted jobs that are not queued yet, because the model is not listed here or the other gateway
has too many unfinished jobs.

### One queue across replicas (NBS-15)

With `GATEWAY_REDIS_URL` set, every replica of a gateway shares one benchmark queue (`bench_shared.go`). The shared
log is a Redis list of the same signed, chained lines as the queue file. Each bench request takes a short Redis lock
(`<prefix>:benchq:lock`, 10 s, waits at most 3 s, then 503), reads the lines other replicas appended, verifies each
one with the queue public key (chain + Ed25519 + field checks, exactly like a file line) and applies it. A change is
appended with a Lua script that adds line N only when the list holds N-1 lines, so even a replica whose lock ran out
can never fork the chain. Each replica also appends every line to its own `GATEWAY_BENCH_QUEUE_FILE`, so the file is a
full verified copy (restarts, `GET /v1/bench/log`). A replica that cannot write its copy answers 503 until a restart and
adds no later line, so the copy never has a gap; at the start it reads the missing lines from the shared list. Shared
beside the log: heartbeats (`benchq:hb`, lease period),
uploaded result records (`benchq:rec`, 7 days, re-hashed when read) and signed capability adverts (`benchq:adv`, until
they expire, signature re-checked when read). A replica that starts with a local queue and an empty Redis list seeds
the list from its file. Rules: every replica needs the same `GATEWAY_BENCH_KEY_FILE` (refused at start otherwise); a
line in Redis that does not verify, or a list shorter than a replica's copy, stops the queue with 503 on every
replica until an operator fixes Redis; compaction is refused (409 `shared_queue`) because the Redis list is not
trimmed yet; contributor credits are booked only by the replica that appends the verdict. Code `bench_shared.go`,
tests `bench_shared_test.go` (miniredis, and real Redis with `P2P_TEST_REDIS_URL`), run
[2026-12-22_071812Z_gateway_ee0d000](../../HistoryTest/runs/2026-12-22_071812Z_gateway_ee0d000/RUN.md).

### Log compaction (NBS-15)

`POST /v1/bench/compact` (full admin key, no body) starts a new queue file with a signed **checkpoint** of the state
the gateway holds now: a `checkpoint` line, one `snap_job` per job, one `snap_shard` per shard (state, lease holder,
lease token hash, result digest, verification fields), one `snap_tally` per provider key with strikes or verified
shards, and `checkpoint_end` with the same counts. The checkpoint's first line continues the hash chain of the old
file (`n` = old head + 1, `prev` = old head hash), so the archive and the new file form one unbroken chain and an
up-to-date replica just reads the checkpoint lines next. Steps: write a temporary file (0600) and fsync it, replay it
into a scratch queue and compare, keep the old file as `<file>.to-<n>.archived` (a second name of the same file; on Windows a copy, see below) (nothing is deleted), close the
old file, rename the new file into place and fsync the folder. The gateway closes the old file first because Windows
does not replace an open file. When the rename still fails after two seconds of trying, for example because another
program has the file open, the gateway removes the new file and the archive name, opens the old file again, checks that
it is the same file with the same length, and goes on with it; without that proof the queue answers 503 until a
restart. If somebody has the file for himself at that moment, as some virus scanners do on Windows, the gateway tries
again for up to two seconds. An archive that already exists is left alone. If the archive name is still there from an
interrupted compaction and names the current file, the next compaction uses it. Leases stay valid.
Answer: `{first_line, head, bytes_before, bytes_after, archived, jobs}`; 409 `compaction_failed` when there is nothing
new since the last compaction or a step fails (the old file stays in use). After compaction `GET /v1/bench/log` answers
410 `compacted` for `from` before `first_line`: a replica that far behind reads the archived file. A checkpoint without
`checkpoint_end` refuses to load (503).
Memory-only facts are not kept: shard duration samples for the ETA and finished jobs already pruned from memory
(those stay in the archive). Code `bench_compact.go`, tests `bench_compact_test.go`, run
[2026-12-22_071110Z_gateway_14d11ca](../../HistoryTest/runs/2026-12-22_071110Z_gateway_14d11ca/RUN.md).

### Queue log replica (NBS-19)

`GET /v1/bench/log?from=N&limit=M` (full admin key, `bench_log.go`) hands out the signed queue file page by page:
`public_key` (the queue key), `domain` (`NEXUS-BENCH-QUEUE-LOG-v1`), `head` (lines in the file), `from` and up to 1,000
lines (8 MiB) exactly as written. Only bytes that were complete when the call started are read. The queue lock is held
only to read the head and to open the file, so a replica pulling a large file never blocks claims, and a compaction in
between cannot mix the numbers of one file with the lines of the other. The master registry in
the private master repository keeps a verified copy (`bench_replica.ts`, `MASTER_BENCH_REPLICA`): it pins the queue key, checks
every line's chain link and Ed25519 signature (the signed text is the line with its `sig` value emptied), stores it
owner-only and witnesses the head in its receipt transparency log. A gateway that rewrote its history would then
disagree with a witnessed head. 409 `not_durable` when the queue has no file.

### Sealed items (NBS-19)

Held-out items of a pack (built with `nexus-bench pack build --sealed-permille`) stay on the master, encrypted, and are
released once, to one job, encrypted to the provider's X25519 vault key (the private master repository, `bench_vault.ts`; release
needs a master admin with scope `apply` and a fresh TOTP code). The provider opens them with
[`p2pbench vault-open`](../commands/p2pbench.md#vault-commands-nbs-19) inside the job workspace, so they are deleted
with it; the pack is retired after use. Release is a manual admin step for now; handing the envelope out with the lease
is a follow-up.

### Developer API for Hugging Face models (NBS-39)

Owner request 2026-12-22: benchmarking is also a **developer API service** for models outside the NEXUS network. A
developer with an API key names a public Hugging Face model and gets a structured JSON answer, `nexus-bench-api-v1`
([schema and example](../files/nexus-bench-api-v1.md)). Hugging Face only for now. Opt-in:
`GATEWAY_BENCH_HF=on` on top of `GATEWAY_BENCH=on` (code: `bench_hf.go`, `bench_hf_reuse.go`, `bench_hf_import.go`,
`bench_hf_store.go`).

```mermaid
sequenceDiagram
  participant D as Developer (API key)
  participant G as Gateway (relay)
  participant H as huggingface.co (fixed host)
  participant Q as Benchmark queue
  D->>G: POST /v1/bench/hf {repo, revision?, file?, suite, tier?, fresh?}
  G->>H: GET /api/models/{repo}/revision/{rev}?blobs=true (no token, no redirects, 20 s, 4 MiB)
  H-->>G: commit sha, gated/private, siblings with LFS sha256, published scores
  G->>G: refuse gated/private/pickle-only, manifest of .safetensors or one .gguf model, model CID
  G->>Q: enqueue (idempotent per key, repo, commit, files, suite, tier)
  G->>Q: finish shards with results that equal jobs have
  G-->>D: nexus-bench-api-v1 (201 new / 200 same)
  D->>G: GET /v1/bench/hf/{job}
  G-->>D: status, queue {position, eta_s}, results[] with verdicts and record links
```

- **Thin layer.** The job is an ordinary queue job (same order, leases, providers, verification, result records as
  `POST /v1/bench/jobs`). Engine plan section 8.7 moves the queue to decentralized signed records; this gateway is then
  one optional relay that offers the API. The model id is computed from public data only, so every relay gets the same
  `model_cid` for the same commit.
- **Pinning.** `revision` (default `main`) is resolved to the full 40-hex commit. The model CID is the CIDv1 (raw,
  sha2-256, `bafkrei...`) of the canonical JSON `{repo, revision, files[{path, sha256, size}] sorted}` over the
  `.safetensors` and `.gguf` files, using Hugging Face's LFS SHA-256 digests. Pickle files never enter it.
- **One file of a GGUF repo.** Such repos hold the same model in many sizes. The developer names one in `file`, else the
  gateway picks by a fixed order ([rules](../files/nexus-bench-api-v1.md#which-files-are-pinned)), so providers download and
  need room for that one only.
- **Needs** are derived from the weight sizes: `disk_mb = ceil(total / 1 MiB) * 2 + 1024`, `ram_mb = ceil(total MiB *
  1.2)`, modality `text`. Shards follow the tier (Quick 1, Standard 4, Full 16).
- **Idempotent.** The request id is `hf-` + SHA-256(repo, commit, suite, tier), and the job id also contains the model CID, so
  the same key asking again (by branch or by commit) gets the same job with 200. Other keys get their own job and cannot see
  this one.
- **One run answers everybody.** A shard of a job is finished with the result that an equal job of another key has already:
  same model CID, suite, tier and number of shards, run within the last 90 days. While such a job is on its way, later ones
  wait for it, at most 6 hours. This happens when a developer asks and when a provider looks for work. `fresh: true` asks
  for new runs ([all rules](../files/nexus-bench-api-v1.md#when-a-result-exists-already)). The queue log records it as a
  lease of `reuse:<provider>` followed by the result, so a restart or another replica reads the same.
- **Answer.** `GET /v1/bench/hf/{job}` (owner or full admin; others 404) reports status, queue position and ETA, and
  one result per finished shard with its score, record digest, NBS-18 verdict and record URL, plus one combined score
  when all shards are in.
- **Results from elsewhere** stand beside the job's own and are never added to its score: `network[]` has records of the
  federation and the peer network, `imported[]` the scores that Hugging Face shows for the model, each with publisher, date,
  link, citation and a label that says how far to trust it. Only benchmarks on a reviewed list are taken, by the rules of
  `nexus-bench import huggingface`. The gateway keeps them beside the model details, signed with the queue key.
- **Model details are kept.** The manifest is stored in `GATEWAY_BENCH_RESULTS_DIR` under its own SHA-256
  (`bench_hf_store.go`). The model CID in the signed job line contains that SHA-256, so an edited file is never used. A
  restart or a log compaction loses nothing, and the claim answer hands the manifest to the provider as `hf`.
- **Records are checked on arrival.** A shard of these jobs finishes only with a record that verifies and names the job's
  model and benchmark. The gateway reads scores from such records only, outside the queue lock.
- **Refusals.** A provider that may not run a job says so once (`refused: true`) and goes on with the next job.

Providers are the usual opt-in providers: `p2pbench` with nexus-engine (runtime, `nexus-bench`, pinned adapters).
Bundling nexus-engine as an optional "Benchmark provider" component of the desktop app is engine plan 8.8 and the
gateway half of row NBS-40 is this API; the desktop bundle is not built yet.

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
| Losing changes when the gateway stops, or when a compaction fails half way | One handle that belongs to the queue and is closed once, after the last request; changes after that are refused; the old file is taken back only when it is the same file with the same length | CWE-404, CWE-636, NIST SI-11 |
| One slow client stops the queue for everybody, or the gateway's stop with it | No route sends, receives or looks anything up while it holds the queue's lock; a stop closes the connections that are left after five seconds | CWE-400, CWE-667, NIST SC-5 |
| Two gateways on one queue file | The length of the file is compared before each line, under a lock on the file; the gateway that writes second stops with 503 and leaves the file as it is | CWE-362, CWE-636, NIST AU-9 |
| Edited, reordered or removed log lines | Hash chain + per-line signature; any failure makes every route answer 503 and leaves the file untouched | NIST AU-10, CWE-636 |
| Stolen or guessed lease | 32-byte lease tokens from crypto/rand, bound to the holder key, compared in constant time; only their SHA-256 is stored | CWE-330, CWE-208, CWE-312 |
| Reading or cancelling someone else's job | Owner-only (or full admin); others get the same 404 as for a missing job | CWE-639, CWE-204 |
| Flooding | Live jobs per key (default 50), 4 leases per provider key, 100,000 live jobs, 512 MiB file cap (new jobs refused, none dropped), request body limit | CWE-400, CWE-770 |
| Hostile bodies | Strict key allow-lists, patterns for CIDs/suites/ids, whole-number ranges; replayed lines re-checked the same way | CWE-20, CWE-502 |
| Data leaks | Public summary has counts only; logs carry key ids, job ids and counts only; result bundles stay off the gateway (only a digest) | CWE-200, CWE-532, CWE-117 |
| Wrong host for a job | Claims must cover disk, RAM, VRAM and modality; with adverts, claims are bounded by what the provider signed | owner rule 2026-12-21 |
| Publisher steers its job to a friendly provider | Random assignment with crypto/rand among active capable providers; the submitter is never drawn, nor whoever listed the model in this gateway's hub or signed its listing, whoever submitted the job; a lapsed offer is redrawn without that provider | CWE-330, CWE-345, plan 8.4 |
| A provider hands in a record made elsewhere | A lease bound to an advert accepts only a record for the job's model signed with the advertised node key | CWE-345 |
| Replayed or stale adverts | The advert names the posting key; issued within 5 minutes; at most 24 hours of life | CWE-294, CWE-613 |
| A provider makes up results | Sampled re-runs by another key, item-by-item comparison, two of three runs decide, strikes and quarantine; calibration jobs with known answers; providers cannot tell checks from normal shards | CWE-345, plan 8.4 |
| An honest provider is struck because its check asked other questions or used another runner version | Only runs of the same test are compared; checks go to providers with fitting settings first | CWE-345 |
| A provider sends a record nobody can compare, to escape the check | A checked job takes only records that verify, name its model and suite and have item scores; a run with odd settings earns nothing and is replaced when two others agree | CWE-347, CWE-345 |
| A provider checks its own work | A re-run or tie-break never goes to the submitter or to a key that already ran that slice | CWE-345 |
| Forged standing | Strikes and credits only come from signed log lines the gateway writes; reinstatement needs a full admin key | NIST AU-10, CWE-285 |
| Tampered stored records | Records are read only by the digest in the signed log, re-hashed before comparison, size-capped | CWE-345, CWE-22, CWE-400 |
| Developer API asks the gateway to fetch an attacker's URL (NBS-39) | No URL or host in the body; the base is the constant `https://huggingface.co` (tests swap an unexported field); path segments escaped; redirects refused | CWE-918, CWE-601 |
| Hostile or huge Hugging Face answers (NBS-39) | 20 s deadline, 4 MiB `io.LimitReader` cap (larger is refused, not truncated), at most 4 lookups at once, 10,000 files; commit, repo id, digests, sizes and file names checked | CWE-400, CWE-770, CWE-20 |
| A developer gets a score it made itself (NBS-39) | A run never finishes a job of the key that made it, whoever's job it was run for | CWE-345 |
| An unchecked or odd result spreads to other jobs (NBS-39) | Only the run that the queue stands by after its check is taken over, read and verified again first; a gateway that checks results now takes no unchecked one; runs with other settings are not mixed; no second credit or strike | CWE-347, CWE-345 |
| Somebody blocks a model by posting a job that is never finished (NBS-39) | Equal jobs wait for at most 6 hours, then get runs of their own | CWE-400 |
| Made-up or hostile published scores on Hugging Face (NBS-39) | Own list `imported[]` with label and citation, never in `score`; reviewed benchmark names only; each entry decoded by itself; texts cleaned and cut; https links to plain host names, never fetched; unmerged proposals marked "unverified claim" | CWE-20, CWE-150, CWE-1007 |
| Someone edits the kept published scores (NBS-39) | The file carries a signature of the queue key and names its model; else it is not shown | CWE-345, NIST SI-7 |
| One developer uses up what Hugging Face allows this address (NBS-39) | After "too many requests" no lookup goes out until the time Hugging Face names (at most 5 minutes); callers get 503 with `Retry-After` | CWE-770 |
| Benchmarking gated, private or pickle weights (NBS-39) | Only `"gated": false` passes (missing or other values fail closed); private/disabled refused; pickle-only repos refused and pickle files never in the manifest | CWE-502, licence terms |
| A provider submits a made-up, foreign or relabelled record (NBS-39) | Signature, canonical form, model CID and benchmark checked before the shard finishes and again before a score is shown | CWE-347, CWE-345 |
| Someone edits stored model details (NBS-41) | Re-hashed against the SHA-256 inside the logged model CID; mismatch = not shown, not leased | CWE-345, NIST SI-7 |
| Provider text in the answer (NBS-39) | Control and format characters dropped, 128 characters at most | CWE-150 |
| Path tricks in repo or file names (NBS-39) | Repo `owner/name` pattern with no `..`; weight paths plain segments only | CWE-22, CWE-20 |
| Users back-dating jobs | Only a full admin key may call `/v1/bench/auto` (it sets an order time in the past); `posted_at` must be within the last year | CWE-285 |

Keys: the queue key (`GATEWAY_BENCH_KEY_FILE`, 64-hex Ed25519 seed, mode 0600, created when missing) signs only what the queue
itself writes: receipts, log lines and the kept published scores, each with its own prefix; use its own file (NIST SP 800-57
key separation). Without a key file an ephemeral key is used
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

- A queue belongs to one gateway (with Redis, to its replicas). Gateways of a federation help with each other's jobs
  ([above](#one-queue-across-a-federation-nbs-27)).
- Federated records are kept in memory only: after a restart they come back as senders rotate (every 10 minutes,
  8 records a call), so a large backlog takes a while to reach a new member.
- The file only grows; at 512 MiB new jobs are refused until an operator compacts it (compaction is a later row).
- Removing lines from the END of the file is not detectable from the file alone (a chain has no end marker); keep
  backups and compare the newest receipts you handed out.
- `needs` of manual jobs and `caps` are still self-stated; automatic Quick jobs derive needs from the model size,
  and adverts make a provider sign its caps, but nothing measures a provider's hardware.
- Random assignment needs more than one active provider to mean anything; with a single provider it behaves like
  FIFO. A drawn provider that is asleep (idle backoff up to 5 minutes) delays its shard by up to 90 seconds per draw.
- The catalog hub (CSH-14) does not exist yet, so `/v1/bench/auto` is called by the operator or a script for now.
- Verification compares keys, not people: one operator with several provider keys could re-run its own work. Adverts
  (`required`) plus contributor accounts with MFA bound to node keys raise the cost; credits are not yet written to
  the shared contributor-credits ledger (a later row).
- Exact item agreement fits greedy text decoding. Sampled generators (image, audio, video) need a looser per-item
  check, which comes with their adapters (NBS-5..11); keep their tolerance in mind before turning verification on.
- A re-run needs a second capable provider, and a tie-break a third; with fewer, a sampled job stays `verifying`.
- A shard that crashes every provider is retried forever (it never drops).
- NBS-39: with a shared queue, another replica finds model details and records through Redis for 7 days. After that only
  the replica that stored them leases the job or shows its score, until the same POST is made again.
- NBS-39: refusals are kept in memory (256 per job); after a restart each provider is asked once more. A job that every
  provider refuses stays queued; `refusals` shows it.
- NBS-39: licences with non-commercial terms are accepted.
- NBS-39: a repo in which any weight file has an odd name or no SHA-256 is refused as a whole, also when another file is asked
  for. A repo with safetensors and GGUF files is always benchmarked with its safetensors files.
- NBS-39: who asks for a model that somebody else has asked for before gets the answer at once, and can tell from that alone
  that somebody did. Neither the key nor the job of the other is named.
- NBS-39: a gateway behind a busy shared internet address meets Hugging Face's limit often, because Hugging Face counts per
  address. The answer is then 503 with `Retry-After`.
- NBS-39: the API depends on the Hugging Face API shape documented in [nexus-bench-api-v1](../files/nexus-bench-api-v1.md);
  if it changes, requests fail closed (502/403).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Every `/v1/bench/` route answers 404 | `GATEWAY_BENCH` is off |
| Every route answers 503 | The queue file or key did not load: see the `bench:` log line (link, chain broken, signature does not verify, unreadable). Restore the file from backup or the matching key; the file is never written over |
| Every route answers 503 and the log says `bench: queue stopped` | Another program has written to the queue file, or a line that did not fit could not be taken back. See that no other gateway uses the file and that it ends with a complete line, then restart this gateway |
| 503 "the gateway is stopping; try again shortly" | The gateway received the stop signal and has closed the queue file. Ask again after the restart; the change was not taken |
| 409 `compaction_failed` "the queue goes on with the old one" | The new file could not take the place of the old one. On Windows, another program (a backup, an editor, a virus scan) had the queue file open; close it and call the route again. Nothing was lost |
| Start fails with "needs GATEWAY_BENCH_KEY_FILE" | A queue file needs a durable key |
| 204 from `/v1/bench/claim` | Nothing fits your caps, or every queued job is your own |
| 409 `lease_lost` | The lease expired, was released or the job was cancelled; claim again |
| 429 on submit | Your key has the most unfinished jobs allowed |
| 403 `advert_required` on claim | Post a signed advert first (`p2pbench --advert-key`) |
| 400 on advert | Wrong key id, clock off by more than 5 minutes, life over 24 hours, unsorted modalities, or bad signature |
| 400 on submit with a record | The lease is bound to your advert key: sign the record with that key and for the job's model |
| 403 `quarantined` on claim | Your key reached `GATEWAY_BENCH_MAX_STRIKES`; ask the operator to check and reinstate it |
| 400 on a digest-only submit | The job is verified or a calibration: upload the record (`p2pbench` does this by itself) |
| Job stays `verifying` | A check waits for a provider that has not run that slice, for the first 24 hours for one with the same settings (runner version, seed) as the first run |
| Jobs end in `needs_attention` though the answers look alike | The providers use different settings or runner versions, so their runs can't be compared: compare `benchmark_version` and `config` in the records and update the runners |
| Gateway refuses to start with a verify share | Set `GATEWAY_BENCH_RESULTS_DIR` |
| `GET /v1/bench/federated` answers 404 | `GATEWAY_BENCH_FEDERATION` is not `accept` or `both` |
| Nothing arrives from other members | The hub needs `GATEWAY_BENCH_FEDERATION_HUB=on`, both members trust level `trusted`, the sender `share`/`both` with `GATEWAY_BENCH_RESULTS_DIR`; look for `bench_records_*` audit events |
| `/v1/bench/hf` answers 404 | `GATEWAY_BENCH_HF` is off, or the Hugging Face repo/revision is private or missing. When the message names another model name, the model was renamed or your letter case differs: ask for that name |
| 422 `file_needed` from `/v1/bench/hf` | The repo has several GGUF files. Put one of the names from the message into `file` |
| 503 with `Retry-After` from `/v1/bench/hf` | Hugging Face limits the requests of this gateway's address. Ask again after that many seconds |
| A job stays `queued` though providers are idle, and an equal job is running | It waits for that job's results, for at most 6 hours. Use `fresh: true` when you want runs of your own |
| 403 `gated` / 422 `pickle_only` from `/v1/bench/hf` | The repo is gated, or has only pickle weights; neither is benchmarked by design |
| 422 `licence` from `/v1/bench/hf` | The model card names no licence, or one that is not on the accepted list |
| Start-up says `GATEWAY_BENCH_HF=on needs GATEWAY_BENCH_RESULTS_DIR` | Set that folder: model details and result records are kept there |
| 400 `the result record is not usable for this job` on submit | The word in brackets says why: `invalid_record` (signature or form), `other_model`, `other_benchmark`, or `no_item_scores` on a checked job |
| 502 / 504 from `/v1/bench/hf` | The gateway cannot reach `huggingface.co:443` (egress policy, proxy) or the answer was too large or unexpected; see the error message |
| Claims return 204 while shards are queued | With random assignment those shards are offered to other providers for 90 s each |

## 8. Test evidence

Stop, compaction and Windows (2026-12-26, `bench_queue_close_test.go`, `line_log_test.go`): every gateway test on Linux with
`-race`, [2026-12-26_125917Z_gateway_271869e](../../HistoryTest/runs/2026-12-26_125917Z_gateway_271869e/RUN.md) (2,169 passed, 0 failed, 20 skipped, no data
race), and the Windows build under Wine, [2026-12-26_130214Z_gateway_271869e](../../HistoryTest/runs/2026-12-26_130214Z_gateway_271869e/RUN.md): of the 35 tests
that were red on `windows-latest` on 2026-12-22, 33 pass. The other two and twelve more need things that Wine does not
have; they passed on GitHub's `windows-latest` with main of 2026-12-26 (CI run 51941691355).

NBS-39/41 (scores in the answer, model details on disk and on the lease, refusals, licence rule):
`go test -race ./internal/gateway -run "TestBench"` and `go test -race ./internal/benchprov ./sharepkg`: 
  [2026-12-22_081751Z_gateway_f769321](../../HistoryTest/runs/2026-12-22_081751Z_gateway_f769321/RUN.md),
  [2026-12-22_081843Z_bench_f769321](../../HistoryTest/runs/2026-12-22_081843Z_bench_f769321/RUN.md).

NBS-39 (developer API for Hugging Face models): `go test -race ./internal/gateway -run "TestBenchHF|TestBench"`
with a fake Hugging Face server (resolve, idempotency, view shape, other key 404, off by default, gated, private,
pickle-only, no weights, no digest, oversized, mismatched and redirected answers, bad bodies):
[2026-12-22_073514Z_gateway_7bddb2c](../../HistoryTest/runs/2026-12-22_073514Z_gateway_7bddb2c/RUN.md) (pass: 36
passed, 0 failed, 1 skipped).

NBS-19 (sealed items, provider side): `go test ./internal/benchprov -run TestVault` (opens the master's TypeScript
envelope; other job, other key, a changed byte and a relabelled job refused; key file owner-only and never
overwritten) and a CLI round trip as an unprivileged user: [2026-12-22_065902Z_bench_ef8b95f](../../HistoryTest/runs/2026-12-22_065902Z_bench_ef8b95f/RUN.md) (pass).

NBS-19 (queue log route): `go test ./internal/gateway -run TestBenchLog` (2 tests: admin only, paging and bad paging,
served lines byte-identical to the file, chain and signatures checked the way a replica checks them, 409 without a
file; writes the cross-language vector used by the private master repository, `bench_replica.test.ts`): run folder in `docs/CHANGELOG.md`.

NBS-27: `go test ./internal/gateway -run BenchFed` (4 tests: config checks and `bench_v1`; end to end a Rust-signed
record reaches the accepting member byte-identical with the hub's origin, tampered and disputed records are not sent,
learned records are not re-shared, unsafe paths and filters refused; public members refused and stop asking, batch
checks and the one-a-minute gate; receiver body checks, duplicate handling and the per-origin cap) and
`go test ./sharepkg -run Bench` (Rust vectors, tamper cases, require-PQ): [2026-12-22_060403Z_gateway_15563c1](../../HistoryTest/runs/2026-12-22_060403Z_gateway_15563c1/RUN.md) (pass).

NBS-18, comparing only runs of the same test (2026-12-26): `go test ./internal/gateway -run
'TestBenchVerify|TestBenchCalibration|TestBenchShards'` (13 tests): checks with another seed, version, data or number of
items cost nobody a strike; two checks that agree with each other replace the first record; no two alike end in
`needs_attention` without a fourth run; a lost record is no strike; unsigned, changed, foreign and item-less records are
refused; fitting providers are asked first, anyone after a day: [225359Z](../../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md).

NBS-18 (first version, 4 of these tests): an agreeing re-run credits both and the first provider never gets its own
re-run; a lying re-run is struck and quarantined; a lying primary is corrected to the agreeing record; a three-way split
ends in `needs_attention`; admin-only reinstatement and calibration; unsampled shards earn nothing; config checks;
strikes, credits and verdicts survive a restart.
`internal/benchprov` adds 1 (item slice passed to the runner, required upload with `--upload` off). Real end to end with
two providers and every shard sampled (records agreed item by item, job `done`, both credited):
[`HistoryTest/runs/2026-12-22_040206Z_bench_1b2945e`](../../HistoryTest/runs/2026-12-22_040206Z_bench_1b2945e/RUN.md) (pass);
race tests [`HistoryTest/runs/2026-12-22_040956Z_gateway_1b2945e`](../../HistoryTest/runs/2026-12-22_040956Z_gateway_1b2945e/RUN.md);
SAST gate [`HistoryTest/runs/2026-12-22_041019Z_sast_1b2945e`](../../HistoryTest/runs/2026-12-22_041019Z_sast_1b2945e/RUN.md).

NBS-16: `go test ./internal/gateway -run TestBench` adds 6 tests in `bench_sched_test.go` (random offers keep order
and exclude the submitter, a lapsed offer is redrawn without that provider, crypto draws spread evenly, advert
binding/time/field/signature checks and claim bounds, lease-bound record checks, automatic Quick jobs, config checks,
shared advert vector); `internal/benchprov` adds 2 (vector, advert before claim and renewal, foreign-bound lease given
back) and `cmd/p2pbench` 1 (advert key file). Real end to end with adverts required:
`scripts/real/nbs_provider_e2e.sh`, run record
[`HistoryTest/runs/2026-12-21_120243Z_bench_6abb33e`](../../HistoryTest/runs/2026-12-21_120243Z_bench_6abb33e/RUN.md) (pass);
race tests [`HistoryTest/runs/2026-12-21_115607Z_gateway_6abb33e`](../../HistoryTest/runs/2026-12-21_115607Z_gateway_6abb33e/RUN.md).

`go test ./internal/gateway -run TestBench` (7 tests): strict bodies, idempotent signed receipts, owner-only views,
FIFO, own-job refusal, resource fit, original place after release and expiry, caps, cancel, restart replay, and
edited / reordered / removed / foreign-key files failing closed. Run record:
[`HistoryTest/runs/2026-12-21_112027Z_gateway_a3b52ec`](../../HistoryTest/runs/2026-12-21_112027Z_gateway_a3b52ec/RUN.md)
(7/7 with `-race`; the full Go job log is attached; one unrelated timing test timed out once under CPU load and
passed 3/3 alone).
