# Distillation ledger reader (DST-10a, LTS-6, LTS-7, DST-8)

Plan: [roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md).
Code: `P2P-AI-Nodes/Go/sharepkg/distilrecord.go` (ledger records) and `loraservice.go` (offer, data key, package header). They
are written by nexus-engine's `nexus-distil` and `nexus-runtime`.

## 1. Overview

nexus-engine records who should teach whom, what the training did, and who measured it again. This Go library function lets a
node or gateway check such a record before it passes it on, without the Rust code. The gateway's
[training board](training-board.md) uses it for everything it takes in, and again for everything it holds at each start.

## 2. How it works

`VerifyDistilRecord(bytes, policy)` returns a short summary or a fixed refusal code. It reads:

| Format | Says |
|---|---|
| `nexus-distil-plan-v1` | this model should teach that one, on this skill, because of these benchmark records |
| `nexus-distil-result-v1` | what the training for a plan did, kept or dropped |
| `nexus-distil-check-v1` | another peer measured the result again |
| `nexus-lora-job-v1` | a LoRA training job: base, data class, where it may run, needs, price cap |
| `nexus-lora-claim-v1` | a provider holds a job for at most 7 days and names its data key |
| `nexus-lora-result-v1` | what the provider's training did: losses, adapter and receipt, or a reason |
| `nexus-lora-verdict-v1` | what the requester measured on rows the provider never saw: accepted or not |
| `nexus-lora-replay-v1` | the requester had two machines do the same training: how far the two adapters are apart, and whether they agree |
| `nexus-distil-effect-v1` | the same benchmark questions without and with an adapter: better, worse or no clear difference on the taught skill and on others |

Three statements around a LoRA job are signed but stand outside the ledger chain. Each has its own function:

| Format | Function | Says |
|---|---|---|
| `nexus-lora-offer-v1` | `VerifyLoraOffer` | what a provider takes, for which board and account, at which price, for 30 days at most |
| `nexus-lora-datakey-v1` | `VerifyLoraDataKey` | the key data is sealed to (X25519 and ML-KEM-768), valid for 366 days at most |
| `nexus-lora-data-v1` | `LoraPackageHead`, `VerifyLoraPackage` | the readable front of a sealed package: from whom, to whom, for which job, and the exact file size |

All fields: nexus-engine, `docs/files/distil-record-formats.md`.

A result or check may hold checked answers: `n` held-out questions, `before` and `after` right. Since plan row DST-14
it can also hold `wins` (wrong before, right after) and `losses` (right before, wrong after), the same questions
compared one by one. With those two counts the gate fails when the lost answers are more than chance explains: in whole
numbers, `(losses - wins)^2 * 10000 > 38416 * (wins + losses)` with more losses than wins, which is the Wilson 95 %
bound above one half. One answer fewer of twenty passes; four lost and none won fails. Without the two counts, as in
older records, `after` may not be below `before`. The Rust reader (`crates/nexus-distil/src/answers.rs` in nexus-engine)
uses the same whole-number rule.

Two adapters **agree** when they are at most 2 % apart (`distance_micro` up to 20,000 millionths of their size), which leaves
room for the rounding of different processors. An effect is `improved` only when the taught skill is `better` and no other
measured skill is `worse`. `better` needs 100 questions, 6 of them decided differently, 2 % more right answers, and more won
than lost questions by the whole-number rule above. The reader computes each of these words again from the signed numbers.

Each record holds its number in the signer's chain (`Seq`) and the CID of the record before it (`Prev`). A relay that keeps
the summaries can see a gap or a rewritten past: two records with one signer and one `Seq`.

## 3. How it is secure

| Threat | Control |
|---|---|
| Forged or edited record | Ed25519, or Ed25519 and ML-DSA-65 together, over one canonical text (CWE-347, NIST SI-7) |
| Signature moved to another record kind | The format id is the signature domain |
| Post-quantum half stripped | A partial set is refused; `NEXUS_REQUIRE_PQ` refuses Ed25519-only records (CWE-757) |
| Private training data sent out | A job marked local, or whose data class forbids its placement, is refused even when its signature is valid (CWE-200, NIST AC-4) |
| Licence that allows local use only | A network plan with that scope is refused |
| "Kept" claimed over bad numbers | The gate is computed again: held-out loss at least 1 % lower and answers not worse (CWE-345) |
| Row-by-row counts that hide a loss | `wins` and `losses` must add up to the two totals and fit inside them, both or neither must be present, and every count fits in 32 bits (CWE-345, CWE-190) |
| A provider called dishonest, or an adapter called better, against the numbers | `agrees`, `change` and `improved` must follow from the signed distance and counts; no benchmark and no skill counts twice (CWE-345) |
| Oversized or odd input | 64 KiB cap before parsing (32 KiB for the statements), whole numbers only, exact field names (CWE-20, CWE-400) |
| An offer used elsewhere | It names one board and one account; the caller compares both (CWE-294, CWE-863) |
| Bytes hidden behind a sealed package | The exact file size follows from the signed header; the caller compares it (CWE-345) |
| Weaker encryption | One suite is known, every other name is refused (CWE-757) |

## 4. How to use it

```go
rec, err := sharepkg.VerifyDistilRecord(body, sharepkg.PolicyFromEnv())
if err != nil {
	return err // a fixed code such as "bad_signature" or "data_may_not_leave"
}
// rec.Kind, rec.CID, rec.Signer, rec.Seq, rec.Prev, ...
```

## 5. Dependencies

Go standard library only, so there was no CVE lookup.

## 6. Limitations & known risks

- It proves who wrote a record. It does **not** prove that the teacher is better. Run `nexus-distil audit` with the cited
  benchmark records before acting on a plan.
- For a repeat it does not check that the two jobs are the same training, and for an effect not that the cited benchmark
  results hold those counts. `nexus-distil` does both with the records at hand (`audit --effect`).
- Some range checks (training settings, memory needs, evidence rows) are left to the Rust reader.
- It checks one record at a time. Forks between records are for the caller to find.

## 7. Troubleshooting

| Code | Meaning |
|---|---|
| `not_canonical` | the bytes were reformatted; pass the original file |
| `pq_required` | the policy wants a post-quantum signature and the record has none |
| `data_may_not_leave` | the job is local, or its data class forbids where it wants to run |
| `gate_not_passed` | the result says "kept" but its own numbers fail the gate |
| `bad_answers` | the answer counts do not fit together: a total above `n`, `wins` and `losses` that do not add up to the totals, or only one of the two |
| `bad_agrees`, `bad_distance` | the two adapters are not as far apart, or as close, as the record says |
| `bad_change`, `bad_improved` | the counts do not say what the word says |
| `items_mismatch` | the questions of the runs do not add up to the total |
| `licence_local_only` | the licence does not allow a plan for other peers |
| `claim_too_long` | a claim may hold a job for 7 days at most |
| `bad_validity` | an offer or data key ends before it starts, or lives too long |
| `bad_suite` | the data key or package uses an encryption this reader does not know |
| `bad_package` | the file does not start like a sealed package, or its header is too large |

## 8. Test evidence

[2026-12-22_084418Z_node_1a7a5fb](../../HistoryTest/runs/2026-12-22_084418Z_node_1a7a5fb/RUN.md), [2026-12-22_085245Z_node_a222748](../../HistoryTest/runs/2026-12-22_085245Z_node_a222748/RUN.md),
and on the merged code before landing: [2026-12-22_094202Z_node_a103687](../../HistoryTest/runs/2026-12-22_094202Z_node_a103687/RUN.md), [2026-12-22_094354Z_node_a9d6d06](../../HistoryTest/runs/2026-12-22_094354Z_node_a9d6d06/RUN.md).
Row-by-row answer counts (DST-14): [2026-12-22_112248Z_node_eb40b4d](../../HistoryTest/runs/2026-12-22_112248Z_node_eb40b4d/RUN.md), whole module [2026-12-22_114239Z_node_26bb01c](../../HistoryTest/runs/2026-12-22_114239Z_node_26bb01c/RUN.md) and, after the second merge of main, [2026-12-22_114738Z_node_a1d873f](../../HistoryTest/runs/2026-12-22_114738Z_node_a1d873f/RUN.md), [2026-12-22_115015Z_node_3ca13bd](../../HistoryTest/runs/2026-12-22_115015Z_node_3ca13bd/RUN.md)
