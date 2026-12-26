# Training board: LoRA training on other machines, and the shared distillation ledger (DST-10b, DST-10c, LTS-6)

> Plan: [roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md).
> Commands: [`p2pai train`](../commands/p2pai-train.md). Settings:
> [nexus-fabric](../configuration/nexus-fabric.md) (`GATEWAY_TRAIN_BOARD*`). Routes: [api/gateway.md](../api/gateway.md).
> Records: [distil-ledger-reader](distil-ledger-reader.md). Security: CWE-345, CWE-639, CWE-863, CWE-294, CWE-770, NIST AC-3,
> AC-4, AU-10, CM-7, SI-7.

## 1. Overview

Somebody wants a LoRA adapter; somebody else has a machine with time to spare. The training itself is done by the programs of
nexus-engine (`nexus-runtime lora-provider`, `lora-accept`, `nexus-distil`), which read and write folders. The training board
is the place in between: a gateway whose operator switched it on carries the signed requests, claims, results and verdicts,
the encrypted data and the finished adapter from one machine to the other. It also passes on the public ledger of who taught
whom, and says which kinds of tasks fail most, so that training starts where it helps.

**The board decides nothing.** It does not choose the provider, does not judge an adapter and cannot read the data. Any
gateway can run a board, a person can use several, and without any board the same files can travel on a stick. Every program
at the ends checks every signature again.

**The provider that trains can read the training data.** Encryption protects the way and the board, not the training. Data that
may not leave your machine is marked `private` in the job, and such a job is refused here.

## 2. How it works

```mermaid
sequenceDiagram
    participant R as Requester (p2pai train)
    participant B as Board (gateway)
    participant P as Provider (p2pai train provide)
    P->>B: signed offer: models, hours, price, this board, this account
    R->>B: signed job (credits up to its price cap are held)
    B-->>P: open jobs
    P->>B: signed claim, data key, benchmark proof
    B-->>R: claims
    R->>R: nexus-distil claims / release: choose one, seal the data
    R->>B: sealed data for that claim
    B-->>P: sealed data
    P->>B: signed result, adapter, replay receipt
    B-->>R: result and adapter
    R->>R: nexus-runtime lora-accept: measure on own rows
    R->>B: signed verdict
    B->>B: accepted: the price goes to the provider, the rest back
```

| Part | Code |
|---|---|
| Records, who may post and see what | `P2P-AI-Gateways/Go/internal/gateway/train_board.go` |
| Sealed data, adapters, receipts; clean-up | `train_files.go` in the same folder |
| Credits | `train_credits.go` |
| Demand per kind of task | `train_demand.go` |
| Readers for the signed statements | `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`, `loraservice.go` |
| Client library and commands | `P2P-AI-Clients/Go/p2pai/training.go`, `cmd/p2pai/train.go`, `train_provide.go` |

**States of a job.** `open`, `claimed`, `sent` (data is here or with the provider), `trained`, `done` (accepted) or `expired`.
An accepted adapter ends the job and every claim that got no data. A failed training or a rejected adapter puts the job back to `open`, so another provider can still take it.

**Two machines, one training.** A requester can let another provider do the same training again (`nexus-distil repeat`) and
sign whether the two adapters agree (`nexus-runtime lora-compare`). The board takes that record only from the one who posted
both jobs, only when it holds both results and both were kept, and once per pair. Everybody who may see the job sees the
record, and it stays like a verdict. No credits depend on it.

**One data key, many claims.** A provider signs one data key for up to 30 days, one host card and its benchmark results. The board
keeps each of them with every claim they are posted for, so every requester finds them; the last claim that goes takes them along.

**Who chooses.** The requester's own program, by accepted earlier work and, when the job asks for one, a benchmark score proven
on that machine. Up to 64 providers may claim one job.

**What stays how long.** Sealed data goes when the job has a result, or after 72 hours. An adapter and its receipt go after 30
days. A finished job with all its records goes after 90 days. The records of the distillation ledger stay until their poster
removes them. An offer ends by itself, after 30 days at most.

### Credits

The [contributor credits](contributor-credits.md) of the gateway, not money. A job may name a `price_cap`; that many credits
of its poster are held at once. A provider's offer names its price. On the verdict `accepted` the price goes to the provider's
key as pending credit, and the rest goes back. When the requester fetches the adapter and says nothing for seven days, the
provider is paid as well. On `rejected`, or when nothing came, nothing is paid. The held credits then stay held until the job's
own end date, because another provider may still take the job, and a job whose data was sent cannot be withdrawn (409). So give
a job with a price an early end date. The board only moves credits and never makes
any, so two keys of one person gain nothing by working for each other. Without `GATEWAY_CREDITS=on` jobs must have a price
cap of 0.

### Demand

`GET /v1/training/demand` lists the task classes that this gateway has at least 50 checked results for, their share, and how
often each tier passes, rounded to a hundredth. It is a hint for the order of lessons; it never starts or allows one. Name the file of
`p2pai train demand > demand.json` as `demand_file` in the `distil-auto.json` of nexus-engine, and the skill asked for most is
trained first.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A board nobody asked for | Off by default; all routes answer 404 | NIST CM-7 |
| Forged or changed records | The same checks as the Rust programs before storing and again at every start; a changed file stops the start | NIST SI-7; CWE-345, CWE-347, CWE-636 |
| Somebody else's data or adapter is read | Files are served to the requester's key and the provider's key only, not even to an admin key; all others get 404 | CWE-639, CWE-204 |
| The operator reads the training data | The board holds only data sealed to the provider's key (X25519 with ML-KEM-768, AES-256-GCM), and `p2pai train send` refuses a file that is not sealed | NIST AC-4, SC-8; CWE-200 |
| The operator reads the finished adapter | **Not prevented.** Adapter and receipt lie on the gateway's disk as they are, for at most 30 days, in a folder for the gateway's account only (0700). Parts of the training text can sometimes be read back out of an adapter | CWE-311, CWE-732; section 6 |
| Private data on its way out | A job with private data, or whose class forbids its placement, is refused even with a valid signature | CWE-200 |
| A copied offer or claim collects work or credits | An offer names one board and one account in its signed text; claims and results count only from that account | CWE-294, CWE-863 |
| An old, cheap or dear offer is brought back | Only a newer offer replaces an offer | CWE-294 |
| Jobs for named machines become known | Shown to the machines they name, their poster and the gateway's admin keys only; a wrong key gets the answer for a job that does not exist | NIST AC-3; CWE-204 |
| Other bytes under a name | Adapter and receipt must have the content id in the signed result; a package's signed header must fit the claim, and its length must be exact | CWE-345 |
| A provider is called dishonest by a stranger | Only the one who asked for both trainings may post a comparison, and `agrees` must follow from the signed distance | CWE-863, CWE-345 |
| Credits from nothing, or paid twice | Transfers only; each claim is settled once under one lock | CWE-362 |
| Flooding | 256 KiB per record, 600 posts an hour, 1,024 records and 16 open jobs per key, 16 open claims per key, 8,192 records in all, 4 uploads at once, a cap per file and a quota for all files, counted before the bytes arrive | NIST SC-5; CWE-400, CWE-770 |
| File names from outside | Content ids only, in an owner-only folder; new files get their name when complete | CWE-22, CWE-732, CWE-367 |
| Key ids or texts in answers and logs | An offer's bytes go back to its own key only, because they hold the account id; logs have key id, content id and fixed words | CWE-359, CWE-117, CWE-532 |

Not solved: a provider can keep a copy of the data; a requester can reject a good adapter (its signed verdict stays readable,
and providers may turn it down next time); a small hidden trigger in an adapter can pass a check on held-out rows, so an
adapter of a stranger gets no tools and no secrets. These controls are engineering measures, not a certification.

## 4. How to use it

**Operator**: choose a folder that survives restarts and is not inside a web root.

```bash
GATEWAY_TRAIN_BOARD=on
GATEWAY_TRAIN_BOARD_DIR=/var/lib/p2p-ai/training
```

**Requester with NEXUS Desktop**: make the job in the window and let `p2pai train carry` move the files.

**Provider and requester** on the command line: step by step on the page of [`p2pai train`](../commands/p2pai-train.md#examples).

## 5. Dependencies

Go standard library and this repository's own packages, so there was no CVE lookup. The cryptography is nexus-engine's.

## 6. Limitations and known risks

| Limit | What to do |
|---|---|
| One gateway process owns the folder. The board is not shared between replicas | Send `/v1/training` to one replica |
| Training on the processor only, plain LoRA only, at most 16 MiB of rows per job | Limits of the engine's provider program |
| A provider whose claim was not chosen, or whose job was taken back, is free for the next job in the next round of `p2pai train provide`, which takes the job's file out of the inbox. A nexus-engine from before 2026-12-27 counts the claim until it runs out (24 hours unless set) | Update nexus-engine, or lower `claim_hours` in the provider file |
| Jobs and claims are visible to every key when the placement is `open` | Name the machines (`trusted`) |
| The finished adapter is not sealed, so the operator of the gateway can read it. Sealing it needs a key of the requester in the signed job and a new version of the job and result records in nexus-engine | Use a gateway whose operator may see the adapter, or one of your own; or carry the files without a board |
| Benchmark proof is checked by the requester's program, not by the board | `nexus-distil claims` |
| The board does not check that two compared jobs asked for the same training | `nexus-distil` does, before it counts the record |
| A requester could sign a false distance to harm a provider | Its signature stands under it, and whoever holds the data can replay the training from the provider's receipt |

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 404 `not_found` on every route | The board is off |
| 409 `other_board`, 403 `other_account` | The provider file names another board or account; compare with `p2pai train status` |
| 403 `no_offer` | Post an offer first; `p2pai train provide` does it from `outbox/offer.json` |
| 409 `price_above_cap` | The job allows fewer credits than the offer asks |
| 409 `offer_not_open` | The offer is for named requesters, the job is open |
| 409 `unknown_reference` | The record it refers to is not on this board, or not for you |
| 402 `not_enough_credits`, 409 `credits_off` | Lower the price cap, or set it to 0 |
| 400 `bad_record`, `bad_file` | The code in brackets says which check failed ([codes](distil-ledger-reader.md#7-troubleshooting)) |
| 507 `storage_full` | The quota or the number of records is used up |
| Start-up stops with `record ... is missing or changed` | A file in the folder was edited or lost. Restore the folder from a backup, or start with an empty one |

## 8. Test evidence

| Run | What it shows | Result |
|---|---|---|
| [`2026-12-26_154544Z_train-board_9b5c8eb`](../../HistoryTest/runs/2026-12-26_154544Z_train-board_9b5c8eb/RUN.md) | One job over a real board with the real programs and Qwen2.5-0.5B: two offers, choice, sealed data, training, a restart of the gateway, the requester's own check, credits, the ledger on a third machine | pass |
| [`2026-12-26_155349Z_go_53d5fe2`](../../HistoryTest/runs/2026-12-26_155349Z_go_53d5fe2/RUN.md) | All Go tests of the gateway, node and client modules with the race detector | pass |
| [`2026-12-26_182305Z_train-board_8d1ee0c`](../../HistoryTest/runs/2026-12-26_182305Z_train-board_8d1ee0c/RUN.md) | The same job from the side of NEXUS Desktop (LTS-8): the runtime server's order, offers, release and check, with `p2pai train carry` moving the files | pass; the same held-out loss as with the commands (0.9254 before, 0.6616 after) |
| [`2026-12-26_181341Z_go_8d1ee0c`](../../HistoryTest/runs/2026-12-26_181341Z_go_8d1ee0c/RUN.md) | All Go tests again, with the carry command and the records of a repeat and of a benchmark effect | pass, 70 packages |
| [`2026-12-26_201144Z_train-board_1cbd66a`](../../HistoryTest/runs/2026-12-26_201144Z_train-board_1cbd66a/RUN.md) | The real programs up to the training (`TRAIN_SKIP=1`), with a second job for the same two providers: both jobs show both data keys | pass |
| [`2026-12-26_200412Z_train-board_e4438ed`](../../HistoryTest/runs/2026-12-26_200412Z_train-board_e4438ed/RUN.md) | The same with the training: the system stopped the provider for lack of memory, because another training ran beside it | fail, see its note |
| [`2026-12-26_203830Z_train-board_fac2b22`](../../HistoryTest/runs/2026-12-26_203830Z_train-board_fac2b22/RUN.md) | With the training of both jobs (`TRAIN_SECOND=1`, 60 rows, 20 steps each): the same provider trains twice with one data key, both adapters are accepted and paid | pass |
| [`2026-12-26_201518Z_go_c30cba9`](../../HistoryTest/runs/2026-12-26_201518Z_go_c30cba9/RUN.md) | All Go tests with the race detector, after companion records are kept once per claim | pass, 70 packages |
| [`2026-12-26_205649Z_go_1f3be89`](../../HistoryTest/runs/2026-12-26_205649Z_go_1f3be89/RUN.md) | The Go client with the state file that Windows can rename; vetted for Windows, run on Linux | pass |
| [`2026-12-26_205800Z_go_d8b823f`](../../HistoryTest/runs/2026-12-26_205800Z_go_d8b823f/RUN.md) | The state file on Windows, 40 rounds of two tests | pass; without the repair 12 of 40 rounds of the first one failed |
