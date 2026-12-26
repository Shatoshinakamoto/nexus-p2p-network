# Pipeline chains: three and more stages, recovery, fair queueing and link-aware planning

Added 2026-12-26 in the C++ runtime (`P2P-AI-Distributed/CPP`). Builds on
[sharded-inference.md](../../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md) and
[split-sessions.md](split-sessions.md).

## 1. Overview

A model that does not fit on two machines can now run on three or more. Because more machines fail more often and links
differ, the same change adds what a chain needs to be usable:

| Need | What was built |
|---|---|
| More than two machines | A worker can be a **middle stage** (`--next`): 2 to 64 stages |
| A stage or the head dies during an answer | **Checkpoint, resume and failover**: the answer goes on in a new session |
| Several heads want one worker | A **fair queue** with a limit per peer |
| Slow or uneven links | A **link probe**, activations in **half precision** or compressed, and a **planner** that uses measured links |

## 2. How it works

```mermaid
flowchart LR
  G[Gateway: signs the plan] -. plan .-> H
  H[Head: layers 0 to 8] -- activations --> M[Middle: layers 8 to 16]
  M -- activations --> T[Tail: layers 16 to 24]
  T -- token --> M
  M -- token --> H
```

**Chain.** The head opens a session with stage 1 and passes the gateway's signed plan on. Every middle stage checks the
plan, opens the session with its own next stage and forwards it. Each hop is its own mTLS connection with signed frames.
The tail picks the token; it travels back over the same hops. A refusal by any stage travels back to the head as a signed
error with its reason.

**Recovery** (`session_checkpoint.hpp`). Decoding is greedy, so the prompt and the tokens so far define everything the
stages hold. A checkpoint is only those token numbers and the model's digest. To go on, the head opens a **new** session
with a **new** plan and sends them again. That one method covers a restarted head, a stage that is replaced and a planned
move. The cost is computing the prompt again; the gain is that no key-value cache, which contains the user's prompt in
another form, ever leaves a machine. `--replay exact` feeds the tokens one by one, as in the first run, so rounding is
the same; `fast` sends them at once.

**Fair queue** (`fair_scheduler.hpp`). A worker with `--queue` lets authenticated connections wait. A free slot goes to
the peer with the fewest running sessions, then to the one that was served longest ago, then to the first in line.
Inside the worker the sessions take turns step by step in the order in which they asked.

**Link probe** (protocol version 2). After the Open the head sends a few signed probe frames and derives bandwidth,
round trip, jitter and, on Linux, loss. **Adaptive compression** (`adaptive_compression.hpp`) keeps the measured ratio
and time of each codec and picks the one with the lowest delivery time; losers are tried again every 128 frames.
**f16** sends each number in 2 instead of 4 bytes.

**Planner** (`link_planner.hpp`). `plan_over_links` gets the memory, the speed and the measured links of up to 7 devices,
tries every order and returns the fastest placement. It refuses a placement with a reason when a token would take longer
than the caller's limit, and it never uses a link that loses more than 5 % of its packets. The command
[`p2p_stage_plan`](../commands/p2p-stage-plan.md) prints the result as the `stages` list of the gateway's pipelines file.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A plan makes a node connect to an address of the attacker's choice | The plan names peers only. Addresses come from the operator's `--next` list; a peer that is not listed is refused | CWE-918 |
| A stage is skipped or swapped | Each hop checks the certificate's peer id against the plan's neighbours and verifies every frame with that peer's pinned key | CWE-290, CWE-345, NIST IA-3 |
| A plan is used again after a failure | Every attempt needs its own plan; a spent plan is never tried again | CWE-294 |
| Someone reads or changes a checkpoint | XChaCha20-Poly1305 with a random nonce, the header is covered, file mode 0600, atomic replace, key wiped from memory | CWE-311, CWE-354, CWE-732, NIST SC-28 |
| One peer takes all slots | Queue length, waiting time and sessions per peer have limits | CWE-770, NIST SC-5 |
| A peer floods the probe | At most 64 frames and 256 KiB per session, enforced by the receiver | CWE-400 |
| A peer reports a better link than it has | The sender measures with its own clock; a peer can only look slower than it is | NIST SI-10 |
| A compressed frame unpacks to something huge | The size is checked against the tensor before unpacking, and compression needs the receiver's signed consent | CWE-409 |

XChaCha20-Poly1305 is not FIPS-approved: do not use checkpoints where FIPS is required. Following these controls does not
by itself make a deployment compliant with a standard; that needs an assessment.

Every stage after the head sees activations from which text can be reconstructed. More stages mean more machines you have
to trust with the prompt.

## 4. How to use it

1. Give each machine a certificate, an identity seed and a trust file with its neighbours' keys
   ([stage-worker-files.md](../files/stage-worker-files.md)).
2. Start the tail, then the middle stage with `--next TAIL=IP:PORT`, both with `--protocol-range 1:2`
   ([worker](../commands/p2p-stage-worker.md)).
3. Optional: measure the links with `--probe on` and let [`p2p_stage_plan`](../commands/p2p-stage-plan.md) choose the order
   and the layers.
4. List the stages in the gateway's [pipelines file](../configuration/gateway-sharded-pipelines.md) and set `head.next` in
   [p2pshard.json](../configuration/p2pshard.md), or run the [head](../commands/p2p-stage-head.md) yourself.

To try all of it on one machine: [split_session_e2e.py](../commands/split-session-e2e.md) with `--second-split`.

## 5. Dependencies

None new. libsodium, zstd, lz4 and OpenSSL at the versions pinned in `P2P-AI-Distributed/CPP/CMakeLists.txt`.

## 6. Limitations and known risks

* Run on one Linux machine only so far. Three real machines, GPUs and Windows are open checks.
* Stages work one after the other. A longer chain fits a larger model; it does not make a token faster.
* A replacement on other hardware can round differently and choose another word where two are almost equally likely.
* Through the gateway a lost session is an error; checkpoints and failover plans work with the head program directly.
* Fast transports (QUIC, RDMA) are not built.

## 7. Troubleshooting

| Message or symptom | Cause and fix |
|---|---|
| `NotAssigned` on a middle stage | The plan's next peer has no `--next` entry, or `--layers` differs from the plan |
| `needs --protocol-range with a maximum of 2 or more` | `f16` and `--probe` need version 2 on both sides: `--protocol-range 1:2` |
| Activations go out uncompressed | The next stage runs without `--accept-compressed on` |
| `BadSignature` with `--resume on` | Wrong key, or the checkpoint file was changed. Start again from the prompt |
| `event=queue_refused` | Raise `--queue`, or the peer already has its share of the queue |

## 8. Test evidence

* `test_pipeline`, `test_mtls` cases 33 to 35, `test_runtime` with a real model: 24 of 24
  ([run](../../HistoryTest/runs/2026-12-26_135343Z_cpp-distributed_bec0678/RUN.md)); the same with AddressSanitizer and
  UndefinedBehaviorSanitizer, no model ([run](../../HistoryTest/runs/2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e/RUN.md)).
* Real programs, gateway included, with a killed head and a lost tail: 18 of 18
  ([run](../../HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678/RUN.md)).
* After the merge with main and with `p2p_stage_plan`: 25 of 25 without and with a real model
  ([run](../../HistoryTest/runs/2026-12-26_143027Z_cpp-distributed_52769f0/RUN.md),
  [run](../../HistoryTest/runs/2026-12-26_143140Z_cpp-distributed_52769f0/RUN.md)), real programs 18 of 18
  ([run](../../HistoryTest/runs/2026-12-26_143116Z_split-sessions_52769f0/RUN.md)).
* Speed: [split-pipeline-benchmarks.md](split-pipeline-benchmarks.md).
