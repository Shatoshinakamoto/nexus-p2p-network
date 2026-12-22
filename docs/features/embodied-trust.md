# Remote-hands trust: receipt-backed reputation, witnesses, physical rehearsal

Rows ENW-13, ENW-5 and ENW-15 of [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Part of remote
hands ([embodied-hands.md](embodied-hands.md)); nothing here runs unless `GATEWAY_EMBODIED_HANDS=on`.

## 1. Overview

Remote hands let one person's agent act on another owner's machine. Before this change, "I did it" was the providing
node's own claim. These three features make that claim checkable:

- **Receipt-backed reputation (ENW-13).** A node's score counts a task only when three things hold. Its receipt
  digest is proven to be in the receipt transparency log (EMB-46). The requester did not dispute it. No witness
  rejected it.
- **Witnessed done (ENW-5).** The requester can ask a second, independent node to check a done-criterion it can check
  by itself: the SHA-256 of an https resource, or an https page that contains a short text. The witness signs its
  verdict with its node key. The signature is stored next to the receipt, so anyone can check it again later.
- **Physical rehearsal (ENW-15).** A physical task (`robot.move`) must first run in a simulator twin. Its "done"
  report must name a passing simulator run. The gateway refuses a physical "done" without one. The provider helper
  will not move a device without one.

## 2. How it works

```mermaid
sequenceDiagram
  participant R as Requester
  participant G as Gateway
  participant P as Provider node
  participant W as Witness node
  participant L as Receipt log (Private master)
  R->>G: submit scope
  P->>G: poll, (rehearse if physical), run, report done + receipt digest (+ rehearsal)
  P->>L: append receipt digest
  R->>G: POST .../logged {sth, index, proof}
  G->>G: verify STH (pinned log key) + RFC 9162 inclusion
  R->>G: POST .../witness {witness, criterion}
  W->>G: GET /v1/embodied/hands/{hp}/witness
  W->>W: fetch public https URL, check criterion
  W->>G: POST verdict + Ed25519 signature
  G->>G: verify signature with witness node key
```

| Route | Who | What |
|---|---|---|
| `POST /v1/embodied/hands/tasks/{id}/logged` `{sth, index, proof}` | requester or provider owner | proves the task's own receipt digest is in a signed log tree |
| `POST /v1/embodied/hands/tasks/{id}/dispute` `{reason}` | requester | `not_done`, `wrong_result`, `damage` or `other`; once per task, within 7 days |
| `POST /v1/embodied/hands/tasks/{id}/witness` `{witness, criterion}` | requester | asks an independent witness provider; one pending ask, at most 3 witnesses |
| `GET /v1/embodied/hands/{hp}/witness` | witness owner | pending checks |
| `POST /v1/embodied/hands/{hp}/witness/{id}` `{verdict, sig}` | witness owner | signed `confirmed` or `rejected` |
| `GET /v1/embodied/reputation/{node key}` | any key | counts and score; also in every `/v1/embodied/bodies` entry |

**Score.** The score is the Wilson lower bound (95 %) of `good / (done + failed)`. A task is `good` when it is done,
logged, not disputed and has no rejecting witness. Refusals, stops and cancels are not the provider's work, so they
are not counted.

**One receipt, one task.** A receipt is the record of one run. The first done report that names a receipt digest
keeps it, for every node on this gateway, as long as that task's outcome is in the book. A second done report with
the same digest is refused with 409 `receipt_reused`, and the task stays running. The provider helper
(`embodiedhands`) then closes that task as `stopped` with the word `receipt_reused` and without the digest, so the
requester is not left waiting for the lease to run out. A stop is not counted, so the refused report changes no
number.

**Same answers as NXDB (ENW-27).** `nxdb serve --embodied` keeps the same kind of reputation book
(nexus-database `body_reputation.rs`). Both sides are tested against one shared list of 21 steps,
`P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json`, which nexus-database writes
(`crates/nxdb/tests/embodied_network.rs`). Copy the file again when it changes there. The gateway test
`TestNXDBReputationVector` (`embodied_nxdb_reputation_test.go`) drives the gateway's own routes with those steps.
After every accepted step the eight numbers (`tasks`, `done`, `logged`, `disputed`, `witnessed`, `witness_rejected`,
`good`, `score`) must equal NXDB's, and every refused step must be refused with the same HTTP status.

| Step in the vector | NXDB | Gateway | Why they differ |
|---|---|---|---|
| The same report sent again | 200, nothing changes | 409 `not_running`, nothing changes | A gateway task is reported once; the numbers are equal either way |
| A verdict signed for another receipt | 400 `receipt_mismatch` | 400 `bad_signature` | The gateway builds the signed statement from the task's own receipt, so the fault shows as a signature that does not fit |
| A dispute reason outside the menu | 400 `bad_reason` | 400 `invalid_request` | Same refusal, the gateway's general word for a malformed body |
| An end time too far ahead, a malformed node key | 400 `bad_time`, 400 `bad_node` | cannot be sent | The gateway stamps the node key and the end time itself; a client never supplies them |

NXDB takes each event as one request to `/v1/reputation`. The gateway has no such route on purpose: its book is
filled only by its own task flow, so no client can hand it an outcome.

**Witness statement.** Ed25519 over `P2P-EMBODIED-WITNESS-V1\n` followed by canonical JSON
`{"criterion":{"kind":..,"url":..,"value":..},"receipt":..,"task":..,"verdict":..}`. Keys are sorted, there are no
spaces, and strings are written as Go `encoding/json` writes them. The shared code is in
`P2P-AI-Nodes/Go/embodiedwitness`, and `TestCanonicalPinned` pins the bytes.

**Rehearsal record.** `{sim, run, result}`: `sim` is a short simulator name, `run` is the SHA-256 of the
simulator's run record, and `result` is `pass` or `fail`.

Code: gateway `embodied_trust.go` (routes, reputation) and `embodied_hands.go` (advert `witness`, report
`rehearsal`). Nodes: `embodiedwitness` (statements, criteria, rehearsal) and `embodiedhands` (`Rehearser`,
`Witness`, `WitnessOnce`, `HTTPSChecker`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Fake reputation from self-reports | Only log-proven receipts count; the digest comes from the task, never from the request | CWE-345, NIST AU-10 |
| One receipt reported for many tasks | The first done report that names a digest keeps it, over all nodes, as long as its outcome is in the book. A later report with it is refused (`receipt_reused`), and so is a proof for any other task | CWE-294 |
| A copied digest proven first | The digest is taken at the report, before the receipt is public in the log, so a node that copies it from the log comes too late | CWE-294, CWE-345 |
| Forged tree heads | STH must be signed by a key pinned in `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS`; RFC 9162 inclusion | CWE-347 |
| Strangers attaching proofs or disputes | Only the requester or the provider owner can attach proofs, and only the requester can dispute or ask; others get 404 | CWE-639, AC-3 |
| Collusion | A witness must differ from the provider's owner key, the provider's node and the requester; each witness node once per task | CWE-284 |
| Forged verdicts | Ed25519 by the witness node key that was asked; domain-separated prefix | CWE-347, SC-13 |
| SSRF through criteria | Criterion URLs must be https, port 443, a dotted public-looking host, with no IP literals, local names or user info. The witness's `HTTPSChecker` also refuses non-public addresses at connect time, after DNS and for every redirect, uses no proxy, and allows at most 3 redirects, 8 MiB and 20 s | CWE-918, CWE-400 |
| Free text in logs/records | Menu words, hex digests and bounded grammars only; audit lines carry ids and words | CWE-20, CWE-117, CWE-532 |
| A robot moving without a rehearsal | Gateway refuses a physical `done` without a passing rehearsal; the provider helper refuses the task before the executor runs | OWASP LLM06, CWE-636 |
| Memory exhaustion | 3 witnesses per task, 512 outcomes per node, 4,096 nodes, 16 KiB proof bodies | CWE-400, CWE-770 |

This is not a compliance claim; formal assessment is needed for that.

## 4. How to use it

1. Run the Private master's receipt log (`MASTER_RECEIPT_LOG=on`) and pin its public key on the gateway:
   `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS=<64 hex>`.
2. After a task is done, append its receipt digest to the log, fetch the tree head and inclusion proof, and post them:
   `POST /v1/embodied/hands/tasks/ht_.../logged {"sth": <GET /v1/receipts/sth answer>, "index": 41, "proof": [...]}`.
3. To get a witness, find one in `GET /v1/embodied/bodies` (`"witness": true`), then post
   `{"witness": "hp_...", "criterion": {"kind": "url_sha256", "url": "https://example.org/report.pdf", "value": "<sha256>"}}`.
4. Witness owners: set `Advert.Witness = true` and `Provider.Witness = &embodiedhands.Witness{Key: nodeKey}`, then
   call `WitnessOnce` on a timer.
5. Robot owners: set `Provider.Rehearser` to your simulator twin. Without it, every `robot.move` task is refused
   with `no_rehearsal`.

## 5. Dependencies

Go standard library only. The node packages `receiptlog` and `embodiedwitness` live in this repo. No new third-party
modules were added, so there are no new CVEs to check (2026-12-12).

## 6. Limitations and known risks

- Reputation lives in memory, like the rest of remote hands. It resets when the gateway restarts, and it is
  per gateway, not shared through federation yet.
- The first done report that names a receipt keeps it. A provider must report to the gateway before it appends the
  receipt to the public log, as in the diagram above. One that publishes first can be blocked by a node that copies
  the digest and reports it sooner. Until 2026-12-22 the digest was only taken when it was proven, which left that
  opening to anyone who read the log.
- The book keeps the newest 512 outcomes of a node. When an outcome leaves the book its receipt is free again, so
  "one receipt, one task" holds for the outcomes the book still knows.
- An executor must write a new receipt for every run. One that hands back the same digest twice gets its second task
  closed as `stopped` / `receipt_reused`.
- Any provider with a running task can learn whether a digest is already taken (the report answers 409). Digests
  of logged receipts are public anyway.
- A witness can only check things visible from the public internet. A file on the provider's own disk cannot be
  witnessed.
- The rehearsal record is the provider's claim. The gateway checks its shape, not that the simulation really ran.
  A witness or a later replay of the run record is what makes it checkable.
- A requester who controls several keys can try to raise a provider's score. Mitigation: each "good" task needs a
  log entry, and the master's per-source daily caps (`MASTER_RECEIPT_LOG_PER_SOURCE_DAY`) bound how many a source
  can add.

## 7. Troubleshooting

| Error code | Meaning |
|---|---|
| `log_not_configured` | `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS` is empty |
| `bad_sth` | the tree head is not signed by a pinned key, or is malformed |
| `bad_proof` | wrong index or proof, or the log holds another digest |
| `receipt_reused` | a done report, or a proof, names a receipt digest that already counts for another task. As a task's `error` word next to status `stopped`: the provider closed the task after that refusal. Check that the executor writes a new receipt for every run |
| `not_independent` | the witness shares an owner or node with the provider, or is the requester |
| `rehearsal_required` / `rehearsal_failed` | a physical done report has no rehearsal, or the rehearsal failed |

## 8. Test evidence

- [HistoryTest/runs/2026-12-12_191158Z_embodied-trust_fcbc1cf](../../HistoryTest/runs/2026-12-12_191158Z_embodied-trust_fcbc1cf/RUN.md): gateway full suite + node packages (pass).
- [HistoryTest/runs/2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7](../../HistoryTest/runs/2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7/RUN.md): ENW-27, the reputation
  vector shared with NXDB, the receipt taken at the report, the late proof; whole gateway package and the node
  packages `embodiedhands`, `embodiedpack`, `cmd/p2phands` (pass).
