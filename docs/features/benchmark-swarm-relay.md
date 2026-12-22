# Gateway as an optional relay to the benchmark peer network (NBS-35, NBS-36 first part)

## 1. Overview

Signed benchmark result records can pass from computer to computer without any gateway (nexus-engine,
`docs/features/benchmark-record-swarm.md`, NBS-34). This page is the network side of that:

- a **gateway** can hand the results of its own benchmark queue to that peer network, and read the results other
  peers produced (`GATEWAY_BENCH_SWARM`);
- a **provider** can hand its own result records to it with `p2pbench swarm-publish`.

Both are off by default, and neither is needed by the peer network: a gateway is one more reader and writer. Results
that were handed over stay available when the gateway is gone.

Not built yet: relaying **job** and **claim** records, and a provider that takes its work from the peer network
instead of one gateway (the rest of NBS-36).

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

`GET /v1/bench/swarm` shows the mode, the counters `sent`, `learned` (fetched and verified) and `refused`, the time
of the last good round and a fixed code for the last failure.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The setting points the gateway at another host (and sends it the token) | The address must be a literal loopback address without credentials, path or query, checked at start; no proxy, redirects refused | CWE-918, NIST SC-7 |
| A peer sends a forged or altered record | Bytes must hash to the listed id; `sharepkg.VerifyBenchResult` checks canonical form and signature (`NEXUS_REQUIRE_PQ` honoured) before storage | CWE-345, CWE-347, NIST SI-7 |
| A peer floods the gateway | 5 pages and 64 fetches per round, 256 KiB per record, 1 MiB per list answer, 20 s per call; the store keeps 2,000 records for the origin `swarm`, 10,000 and 128 MiB in total | CWE-400, CWE-770 |
| A bad record is fetched again and again | Ids already fetched or refused are remembered (50,000 at most) | CWE-400 |
| Token leak | Read on every round from an owner-only file (refused when group or others can read it), 16 to 512 printable characters, never logged or shown by the status route | CWE-522, CWE-532, CWE-113 |
| Log injection through runtime answers | Only fixed codes are logged | CWE-117 |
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
GATEWAY_BENCH_SWARM_TOKEN_FILE=/etc/p2p-gateway/runtime-token   # chmod 600
GATEWAY_BENCH_SWARM_POLL_SEC=60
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

## 6. Limitations and known risks

- Result records only. Job and claim records are not relayed, so the queue itself still lives on the gateway.
- Imported records are in memory and are read again after a restart.
- A valid record from an unknown signer is still only a claim; decide whom to trust before you rely on it.
- Everything a gateway exports is public to every peer that shares benchmark records.
- Checked against one real runtime on one machine. Two computers on different networks are a PC check (engine plan).
- `p2pbench swarm-publish` was not run on Windows or macOS.

## 7. Troubleshooting

| `last_error` or message | Meaning | Fix |
|---|---|---|
| `unreachable` | No runtime answers at the address | Start `nexus-runtime serve`, check the port |
| `token_refused` | The runtime did not accept the token | Put the runtime's current management token in the file |
| `token_file`, `token_file_mode` | The file is missing, empty, too long, or readable by others | `chmod 600`, one line, 16 to 512 characters |
| `runtime_sharing_off` | The runtime does not share benchmark records | `nexus-runtime swarm set share_bench on` (needs `share_community`) |
| `list_invalid`, `list_refused` | The runtime's answer is not what NBS-34 defines | Update the runtime |
| start fails with `GATEWAY_BENCH_SWARM_URL must be ...` | Not a literal loopback address | Use `http://127.0.0.1:<port>` |

## 8. Test evidence

- Against a real nexus-runtime ([nbs-swarm-relay-e2e](../commands/nbs-swarm-relay-e2e.md)): [2026-12-22_095813Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md) (pass)
- Unit tests with the race detector: [2026-12-22_095819Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md)
- Full gateway and node Go suites: [2026-12-22_095918Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095918Z_bench_1290ad8/RUN.md)
