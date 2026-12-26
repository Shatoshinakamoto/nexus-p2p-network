# Gateway as an optional relay to the benchmark peer network (NBS-35, NBS-36 first part)

## 1. Overview

Signed benchmark result records can pass from computer to computer without any gateway (nexus-engine,
`docs/features/benchmark-record-swarm.md`, NBS-34). This page is the network side of that:

- a **gateway** can hand the results of its own benchmark queue to that peer network, and read the results other
  peers produced (`GATEWAY_BENCH_SWARM`);
- a **provider** can hand its own result records to it with `p2pbench swarm-publish`.

Both are off by default, and neither is needed by the peer network: a gateway is one more reader and writer. Results
that were handed over stay available when the gateway is gone.

A gateway can also work on the **jobs** that travel between peers (`GATEWAY_BENCH_SWARM_JOBS`): as a *witness* it
says, signed with its benchmark key, when it first saw each job; with *accept* it also puts the jobs of submitter keys
you allow into its own queue, so its providers run them and the results go back to the peers.

Not built yet: relaying **claim** records and this gateway's own queued jobs to the peers, and a provider that takes
its work from the peer network instead of a gateway (the rest of NBS-36).

## 2. How it works

```mermaid
flowchart LR
  Q[Gateway benchmark queue] -- export: verified own results --> R[nexus-runtime on the same machine, share_bench on]
  P[p2pbench swarm-publish] -- verified result records --> R
  R <-- encrypted peer sessions --> N[Other peers]
  R -- import: listed ids, then records --> V[Gateway: hash and signature check]
  V --> F[GET /v1/bench/federated, origin swarm]
  V --> M[Minimum-score routing]
```

The gateway and `p2pbench` speak only to a `nexus-runtime` on the same machine, over its local routes
`/v1/nexus/swarm/bench/records` and `/record`, with the runtime's management token.

One round (every `GATEWAY_BENCH_SWARM_POLL_SEC` seconds):

1. **Export** (`export` or `both`): up to 8 of the gateway's own result records, in rotation. Only records the queue
   stands by are sent, the same rule as for [federation](benchmark-queue.md): finished, not a calibration job, verdict
   not pending, disputed, needs attention or failed calibration.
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

`GET /v1/bench/swarm` shows the mode, the job mode with `witnessed`, `jobs_queued`, `jobs_skipped` and
`jobs_refused`, the counters `sent`, `learned` (fetched and verified) and `refused`, the time
of the last good round and a fixed code for the last failure.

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

Check it: `GET /v1/bench/swarm` and `GET /v1/bench/federated` (entries with `"from": "swarm"`).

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

- Claim records are not relayed by the gateway, and jobs queued at this gateway by its own users are not handed to
  the peers. Providers that work without a gateway use claims: [benchmark swarm work](benchmark-swarm-work.md).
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
| `list_invalid`, `list_refused` | The runtime's answer is not what NBS-34 defines | Update the runtime |
| `queue_unavailable` | The benchmark queue could not load (key or queue file) | See the gateway log line that starts with `bench:` |
| `jobs_skipped` grows | Allowed jobs whose model is not a model listing here, or the queue's caps were reached | List the model on this hub, or wait |
| start fails with `GATEWAY_BENCH_SWARM_URL must be ...` | Not a literal loopback address | Use `http://127.0.0.1:<port>` |

## 8. Test evidence

- Against a real nexus-runtime ([nbs-swarm-relay-e2e](../commands/nbs-swarm-relay-e2e.md)): [2026-12-22_095813Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md) (pass)
- Unit tests with the race detector: [2026-12-22_095819Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md)
- Job side against a real nexus-runtime and nexus-bench: [2026-12-22_101735Z_bench_27170f2](../../HistoryTest/runs/2026-12-22_101735Z_bench_27170f2/RUN.md) (pass)
- Job side unit tests with the race detector, and all Go packages: [2026-12-22_101743Z_bench_27170f2](../../HistoryTest/runs/2026-12-22_101743Z_bench_27170f2/RUN.md)
- Full gateway and node Go suites: [2026-12-22_095918Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095918Z_bench_1290ad8/RUN.md)
