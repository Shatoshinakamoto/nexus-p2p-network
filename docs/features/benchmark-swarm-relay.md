# Gateway as an optional relay to the benchmark peer network (NBS-35, NBS-36)

## 1. Overview

Signed benchmark result records can pass from computer to computer without any gateway (nexus-engine,
`docs/features/benchmark-record-swarm.md`, NBS-34). This page is the network side of that:

- a **gateway** can hand the results of its own benchmark queue to that peer network, and read the results other
  peers produced (`GATEWAY_BENCH_SWARM`);
- a **provider** can hand its own result records to it with `p2pbench swarm-publish`.

With `GATEWAY_BENCH_SWARM_URL=federation` the same relay works with the gateways of a federation instead of a runtime:
see [one queue across a federation](benchmark-queue.md#one-queue-across-a-federation-nbs-27).

Both are off by default, and neither is needed by the peer network: a gateway is one more reader and writer. Results
that were handed over stay available when the gateway is gone.

A gateway can also work on the **jobs** that travel between peers (`GATEWAY_BENCH_SWARM_JOBS`): as a *witness* it
says, signed with its benchmark key, when it first saw each job; with *accept* it also puts the jobs of submitter keys
you allow into its own queue, so its providers run them and the results go back to the peers.

And it can **offer** the jobs of its own queue to peers (`GATEWAY_BENCH_SWARM_OFFER_MIN`): when a benchmark of a model in its
hub has waited too long, because its own providers are busy, missing or too small, providers that work
[without any gateway](benchmark-swarm-work.md) do the rest, and their results finish the job here. Its own providers go on
with the same jobs, and tell the peer network which shards they run, so no shard is done twice.

## 2. How it works

```mermaid
flowchart LR
  Q[Gateway benchmark queue] -- export: verified own results --> R[nexus-runtime on the same machine, share_bench on]
  Q -- offer: signed jobs that waited too long --> R
  O[Own providers] -- signed claims and part records --> Q
  P[p2pbench swarm-publish] -- verified result records --> R
  R <-- encrypted peer sessions --> N[Other peers]
  R -- import: listed ids, then records --> V[Gateway: hash and signature check]
  V --> F[GET /v1/bench/federated, origin swarm]
  V --> M[Minimum-score routing]
  N <-- p2pbench swarm-work --> W[Providers without a gateway]
  R -- finished shards of offered jobs --> Q
```

The gateway and `p2pbench` speak only to a `nexus-runtime` on the same machine, over its local routes
`/v1/nexus/swarm/bench/records` and `/record`, with the runtime's management token.

One round (every `GATEWAY_BENCH_SWARM_POLL_SEC` seconds):

1. **Export** (`export` or `both`): the claims that own providers signed for jobs of the peer network, then up to 8 of
   the gateway's own result records, in rotation. Only records the queue stands by are sent, the same rule as for
   [federation](benchmark-queue.md): finished, not a calibration job, verdict not pending, disputed, needs attention or
   failed calibration. A record that is one shard of several goes out only together with its producer's signed statement
   which shard it is (the part record, sent first); alone, peers would take it for a run of the whole test.
2. **Import** (`import` or `both`): up to 5 list pages of result record ids; up to 64 records not seen before are
   fetched. A record is kept only when its bytes hash to the listed id and its signature verifies. Kept records are
   in memory only, next to federated records, with `from: "swarm"`. The gateway's own records that come back are not
   stored a second time.

3. **Jobs** (`GATEWAY_BENCH_SWARM_JOBS=witness` or `accept`): up to 64 job records not seen before are fetched and
   verified. Jobs posted more than 30 days ago or more than 5 minutes in the future are ignored. For each other job
   the gateway signs a witness record (`nexus-bench-witness-v1`: job id, the time now) with its benchmark key and
   hands it to the runtime. The peer network orders jobs by witness times of keys other than the submitter, never by
   the submitter's own clock. With `accept`, a job is also queued here when its submitter key is on
   `GATEWAY_BENCH_SWARM_JOB_KEYS` and its model is a model listing of this gateway's own hub. The queue order time is
   this gateway's own sighting. The same job is never queued twice.

4. **Offers** (`GATEWAY_BENCH_SWARM_OFFER_MIN` above 0): the next section.

`GET /v1/bench/swarm` shows the mode, the job mode with `witnessed`, `jobs_queued`, `jobs_waiting` (accepted, not queued yet), `jobs_paused`, `jobs_skipped` (too
many shards, too many waiting, or too old) and
`jobs_refused`, the counters `sent`, `learned` (fetched and verified) and `refused`, for offers `offer_after_min`,
`offered` (job records signed) and `taken` (runs of peers taken over), the time of the last good round and a fixed code
for the last failure.

### Offering waiting jobs to peers

```mermaid
sequenceDiagram
    participant G as Gateway (queue)
    participant R as nexus-runtime of the gateway
    participant W as Peers with p2pbench swarm-work
    participant O as Own provider (p2pbench run)
    Note over G: a job for a listed model has waited OFFER_MIN minutes
    G->>R: signed job record (model package, test pack, benchmark, tier, shards, needs)
    W->>R: claim, result and part record of shard 0
    O->>G: takes shard 1; its lease carries the job record
    O->>G: signed claim with the heartbeat, result and part record with the upload
    G->>R: claim, part record, result of shard 1
    R->>G: records of shard 0
    Note over G: checks them, finishes shard 0 as if an own provider had handed it in
```

**Which jobs are offered.** The model must be a listing of this gateway's own hub (its content id is public then), the
benchmark must have a test pack in `GATEWAY_BENCH_SWARM_PACKS`, and at least half of the job must still wait. Never offered:
calibration jobs, jobs of the Hugging Face API, and jobs that came from the peer network themselves. A round looks at the
256 oldest waiting jobs, at most 16 of one submitter, and signs at most 32 records.

**What a peer sees.** The record names the package, the test pack, the benchmark, tier, number of shards and needs, and
this gateway's benchmark key. It does not say who posted the job. The share of results to check is
`GATEWAY_BENCH_VERIFY_PERMILLE`, so peers check each other as often as this gateway checks its own providers. Equal
jobs of several submitters share one record.

**Whose runs count.** Only those of the keys in `GATEWAY_BENCH_SWARM_PROVIDERS`, without those that are quarantined here or
that others contradicted too often in the network, and for each job without whoever posted it, listed the model or
signed its listing. Which run of a shard stands is decided by the rule that all peers use
([which run counts](benchmark-swarm-work.md#which-run-counts)).

**Taking a run over.** The record is fetched by its content id, checked like an upload of an own provider and must be the
same test (settings) as what the job has already. In a job that is checked, a run waits up to 30 minutes for a peer that
starts to check it, and as long as that peer's claim lasts; `verified` means that a peer confirmed it, `unsampled` that
nobody did. The shard is then finished here. The queue knows the peer as `swarm:<first 32 digits of its key>`: under this
name a full admin sees its strikes and can clear them. Peers earn no contributor credit at this gateway.

**Own providers and peers at the same time.** A shard that a peer has claimed is left to that peer while its claim lasts
(at most an hour). When an own provider takes a shard of such a job, its lease carries the signed job record
(`network_job_b64`); `p2pbench` with `--advert-key` then signs a claim and, for its result, a part record. The gateway
can't sign these itself: it only checks them and hands them on.

**A score that exists already.** When somebody else's job in the network asked for the same package, pack and number of
shards (or a larger tier) and was finished in the last 30 days by providers on the list, its runs finish the job here, and
nothing is run again.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The setting points the gateway at another host (and sends it the token) | The address must be a literal loopback address without credentials, path or query, checked at start; no proxy, redirects refused | CWE-918, NIST SC-7 |
| A peer sends a forged or altered record | Bytes must hash to the listed id; `sharepkg.VerifyBenchResult` checks canonical form and signature (`NEXUS_REQUIRE_PQ` honoured) before storage | CWE-345, CWE-347, NIST SI-7 |
| A peer floods the gateway | 5 pages and 64 fetches per round, 256 KiB per record, 1 MiB per list answer, 20 s per call; the store keeps 2,000 records for the origin `swarm`, 10,000 and 128 MiB in total | CWE-400, CWE-770 |
| A bad record is fetched again and again | Ids already fetched or refused are remembered (50,000 at most) | CWE-400 |
| Token leak / path replacement | Read on every round from the opened regular file; symlinks, path swaps, oversized reads and unsafe permissions are refused. Unix checks group/other mode bits. Windows checks the file owner and every effective allow ACE; only the current user, SYSTEM and local Administrators are trusted. Tokens are 16–512 printable characters and are never logged or shown by the status route. | CWE-59, CWE-367, CWE-522, CWE-532, CWE-113 |
| Log injection through runtime answers | Only fixed codes are logged | CWE-117 |
| Anyone on the peer network puts work on this gateway's providers | `accept` is deny by default: it needs a list of submitter keys, the model must be a model listing of this gateway's own hub, and the queue's caps per key and in total apply | CWE-285, NIST AC-3 |
| A submitter jumps the queue with an early `posted_at` | The order time is this gateway's own sighting; `posted_at` is only checked to be recent | CWE-345 |
| A forged or altered job | Bytes must hash to the listed id; `sharepkg.VerifyBenchJob` checks canonical form, every field rule and the signature. The rules are pinned to the Rust writer by shared test records | CWE-347, CWE-20 |
| Old jobs replayed, floods of jobs | 30-day and 5-minute limits, 64 jobs per round, ids remembered | CWE-294, CWE-400 |
| Witnesses from throw-away keys | A lasting key is required (`GATEWAY_BENCH_KEY_FILE`) | CWE-345 |
| Unverified results leave the gateway | Export sends only records that verify and that the queue stands by | CWE-345 |
| One shard of a test passes for the whole score | It leaves only with the part record that its own producer signed; the gateway checks that the record names the leased shard, the result and a job record it knows for exactly this test | CWE-345, CWE-347 |
| A provider claims shards it did not get, to keep peers away | A claim is passed on only when the node key bound to the lease signed it, for the leased shard, for at most an hour | CWE-345, CWE-400 |
| Strangers finish this gateway's jobs with made-up scores | Deny by default: `GATEWAY_BENCH_SWARM_PROVIDERS` names whose runs count, and offers don't start without it | CWE-285, NIST AC-3 |
| Somebody scores their own model or their own job | Runs of the submitter, of whoever listed the model and of the key that signed the listing don't count | CWE-345 |
| A peer hands in the run of another test, or an altered record | Fetched by content id and verified again; model, benchmark and settings must fit, and with checks the answers must be in the record | CWE-347, CWE-345, CWE-20 |
| Offers give away what users benchmark | Only models that this gateway's hub lists in public; the submitter is not named; calibration jobs stay here | CWE-200 |
| A submitter picks easy questions for the public score | Somebody else's job answers one here only with the same test pack | CWE-345 |
| Offers flood the network or a round never ends | 256 jobs looked at, 16 per submitter, 32 records signed and 64 runs taken over per round; at most 900 own job records in the network | CWE-770, NIST SC-5 |
| Two gateways, or a peer and an own provider, finish one shard at the same time | Every change goes through the queue's lock and log; whoever comes second changes nothing | CWE-362 |

Imported records say what a signer claims. They do not become this gateway's own results; minimum-score routing
counts them only under its own rules ([minimum-score routing](minimum-score-routing.md)).

## 4. How to use it

On the gateway's machine, run a `nexus-runtime` with the swarm on and both sharing switches set:

```bash
nexus-runtime swarm enable --accept
nexus-runtime swarm set share_community on
nexus-runtime swarm set share_bench on
```

Put the runtime's management token in a file only the gateway user can read, then set:

```bash
GATEWAY_BENCH=on
GATEWAY_BENCH_RESULTS_DIR=/var/lib/p2p-gateway/bench-results
GATEWAY_BENCH_SWARM=both                       # off | export | import | both
GATEWAY_BENCH_SWARM_URL=http://127.0.0.1:11436
GATEWAY_BENCH_SWARM_TOKEN_FILE=/etc/p2p-gateway/runtime-token   # Unix: chmod 600; Windows: owner-only DACL
GATEWAY_BENCH_SWARM_POLL_SEC=60
```

For jobs, add (the key file makes the witness key lasting):

```bash
GATEWAY_BENCH_KEY_FILE=/var/lib/p2p-gateway/bench-key.hex
GATEWAY_BENCH_SWARM_JOBS=witness               # off | witness | accept
# accept only: whose jobs this gateway's providers run (64-hex Ed25519 keys), and the hub must be on
GATEWAY_BENCH_SWARM_JOB_KEYS=<submitter key>,<submitter key>
GATEWAY_HUB=on
```

To offer jobs that waited an hour, add (the key file above is needed too):

```bash
GATEWAY_HUB=on
GATEWAY_BENCH_SWARM_OFFER_MIN=60               # 0 = off
# whose runs count: 64-hex Ed25519 public keys, the ones their runners sign results with
GATEWAY_BENCH_SWARM_PROVIDERS=<provider key>,<provider key>
# which benchmarks may be offered, each with the content id of its test pack: nexus-share cid PACK/pack.json
GATEWAY_BENCH_SWARM_PACKS=gsm8k=bafkrei...,ifeval=bafkrei...
```

Tell these providers to follow your hub and to use the same packs
([providers without a gateway](benchmark-swarm-work.md#4-how-to-use-it)). For checks you need at least two of them, for a
decision about a disagreement three. Your own providers should run `p2pbench` with `--advert-key`, or peers can't know what
they are doing.

Check it: `GET /v1/bench/swarm` and `GET /v1/bench/federated` (entries with `"from": "swarm"`). A job that is in the
peer network shows its id there as `network_job` in `GET /v1/bench/jobs/{id}`.

A provider publishes its own records, for example the folder of `p2pbench own --records`:

```bash
p2pbench swarm-publish --token-file ~/.config/nexus/runtime-token ~/bench/records
```

See [p2pbench](../commands/p2pbench.md#swarm-publish-nbs-36) and the settings in
[nexus-fabric](../configuration/nexus-fabric.md).

## 5. Dependencies

No new third-party code: Go standard library and this repository's `sharepkg` verifier. Needs a `nexus-runtime` of
nexus-engine with NBS-34 (main of 2026-12-22 or later). No CVE lookup was needed.

The Go reader of job and witness records (`P2P-AI-Nodes/Go/sharepkg/benchqueue.go`) is pinned to the Rust writer by
`sharepkg/testdata/bench-queue-vectors.json`: two jobs and two witnesses written by the real
`nexus-bench queue sign-job` and `sign-witness` (Ed25519 and hybrid), added 2026-12-22 by the benchmark thread. Do not
edit it by hand; write it again with those commands when the record format changes.

## 6. Limitations and known risks

- Not every waiting job can be offered: models that are not in this gateway's hub, jobs of the Hugging Face API and
  benchmarks without a pack in the settings stay with own providers. So do jobs of which only a check still waits.
- Peers recognize only packages with exactly one whole-model file ([rule](benchmark-swarm-work.md#jobs-that-name-a-catalog-package)).
  Nobody takes offers for other packages.
- What is out can't be called back: cancelling a job here ends it here, but peers may still finish the record in the
  network. A check that comes after a run was taken over changes nothing here any more.
- Whoever listed or signed a model may also work as a listed provider. Its runs don't count for that model, so a small
  group can end up with nobody who may do it, and the job waits for own providers.
- Shards that own providers finished before a job was offered have no statement for the network, so peers may run them
  again. After a restart, single shards of an unfinished job leave with the next offer round.
- With checks on (`GATEWAY_BENCH_VERIFY_PERMILLE` above 0) the shard of an own provider reaches the network only after it was
  checked here. Until then peers see its claim, which ends after an hour. An own provider that is also on the peer list
  and loses its lease keeps its shard from others until then, too.
- Own providers without `--advert-key`, and gateways that only import, tell the network nothing. Results of jobs with
  several shards then stay here, also those of the Hugging Face API. (Before 2026-12-26 they went out without a statement and
  looked like whole runs.)
- Two gateways with the same benchmark key can sign two records for the same test in the same moment. Peers run only one of
  them.
- An offer is public and stays in the network for up to 30 days: every peer can read which listed models this gateway wanted
  scored, with which benchmark, and when.
- An accepted job runs with the pack this gateway's providers have for that benchmark; the job's `pack_cid` is not
  fetched. Jobs for models this gateway's hub does not list are witnessed but not run.
- A witness says when this gateway saw a job, nothing about the job being good.
- Imported records are in memory and are read again after a restart.
- A valid record from an unknown signer is still only a claim; decide whom to trust before you rely on it.
- Everything a gateway exports is public to every peer that shares benchmark records.
- Checked against one real runtime on one machine. Two computers on different networks are a PC check (engine plan).
- Windows: the gateway checks the access list of its swarm token file, and a compaction of the queue replaces the file with `MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH)` (`internal/replacefile`). The regression tests of 2026-12-23 were green on GitHub's `windows-latest` in CI run 51941691355 (2026-12-26).
- `p2pbench swarm-publish` was not run on Windows or macOS.

## 7. Troubleshooting

| `last_error` or message | Meaning | Fix |
|---|---|---|
| `unreachable` | No runtime answers at the address | Start `nexus-runtime serve`, check the port |
| `token_refused` | The runtime did not accept the token | Put the runtime's current management token in the file |
| `token_file`, `token_file_mode` | The file is missing, non-regular, too long, path-swapped, or grants access to an untrusted principal | Unix: `chmod 600`; Windows: restrict the DACL to the current user, SYSTEM and local Administrators; one line, 16 to 512 characters |
| `runtime_sharing_off` | The runtime does not share benchmark records | `nexus-runtime swarm set share_bench on` (needs `share_community`) |
| `list_invalid`, `list_refused`, `runtime_error` | The runtime's answer is not what NBS-34 defines | Update the runtime |
| `runtime_too_old` | The runtime does not know a kind of record that offers need | Update the runtime |
| `out_of_time` | A round did not read everything in time. What was read is kept, the next round goes on | Nothing, unless it stays: then the runtime is overloaded |
| `offered` stays 0 | Nothing waited long enough, the model is not in this hub, its benchmark has no pack in `GATEWAY_BENCH_SWARM_PACKS`, or nobody on the provider list may run it | See "Which jobs are offered" above |
| `offered` grows, `taken` stays 0 | No listed provider has the model and the pack, or its runtime does not follow this hub | Look at the provider's `skipped` reasons ([troubleshooting](benchmark-swarm-work.md#7-troubleshooting)) |
| start fails with `GATEWAY_BENCH_SWARM_OFFER_MIN needs ...` | Offers need the relay, a key file, a results folder, the hub, providers and packs, and can't be used with `NEXUS_REQUIRE_PQ` | Set what the message names |
| `queue_unavailable` | The benchmark queue could not load (key or queue file) | See the gateway log line that starts with `bench:` |
| `jobs_waiting` stays above 0 | Allowed jobs whose model is not a model listing here, or the queue's caps were reached | List the model on this hub, or wait |
| start fails with `GATEWAY_BENCH_SWARM_URL must be ...` | Not a literal loopback address | Use `http://127.0.0.1:<port>` |

## 8. Test evidence

- Offers, statements of own providers and take-over: unit tests with the race detector [225359Z](../../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md); a listed model
  from the hub to two peers' scores with the real gateway, runtime, model and `nexus-bench`
  ([nbs-swarm-offer-e2e](../commands/nbs-swarm-offer-e2e.md)): [225409Z](../../HistoryTest/runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md)
- Against a real nexus-runtime ([nbs-swarm-relay-e2e](../commands/nbs-swarm-relay-e2e.md)): [2026-12-22_095813Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md) (pass)
- Unit tests with the race detector: [2026-12-22_095819Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md)
- Job side against a real nexus-runtime and nexus-bench: [2026-12-22_101735Z_bench_27170f2](../../HistoryTest/runs/2026-12-22_101735Z_bench_27170f2/RUN.md) (pass)
- Job side unit tests with the race detector, and all Go packages: [2026-12-22_101743Z_bench_27170f2](../../HistoryTest/runs/2026-12-22_101743Z_bench_27170f2/RUN.md)
- Full gateway and node Go suites: [2026-12-22_095918Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095918Z_bench_1290ad8/RUN.md)
