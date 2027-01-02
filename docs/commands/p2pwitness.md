# p2pwitness

Gives the signed training ledger a public time stamp, and checks later that nobody wrote the history anew. Row DST-11 of
[the training plan](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md). Source:
`P2P-AI-Nodes/Go/cmd/p2pwitness/main.go`; library [receiptlog](../features/receipt-log-verifier.md).

**Why.** Every signer of the ledger has its own chain of records. A peer that has seen two versions of a chain has the proof
that its signer cheated. A peer that joined later and has only the second version sees nothing wrong. With this command the
newest record of each chain is put into an independent log that can only grow. The log signs what it holds and when. If the
chain is written anew afterwards, the proof no longer fits, and `check` says so.

The ledger works without it. A proof shows that a record existed at a certain time, not that what it says is right.

## Synopsis

```
p2pwitness post  --ledger DIR --witness DIR --log URL --log-key HEX [--signer HEX] [--allow-http]
p2pwitness check --ledger DIR --witness DIR --log-key HEX [--log URL] [--allow-http]
```

`post` checks the kept proofs first and sends nothing when one of them does not hold. Then it sends the newest record of every
chain that has no proof yet. Run it from time to time, for example once a day: records between two runs are covered too,
because each record names the one before it.

`check` compares the proofs with the ledger. Without `--log` it needs no network. With `--log` it also asks the log for the
proof that its present content only added to what it had signed before.

Privileges: an ordinary user (CWE-250).

## Options

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--ledger` | folder | required | the ledger folder of `nexus-distil`; read only |
| `--witness` | folder | required | one proof file per record that was sent, `SIGNER-NUMBER.json`; `post` makes the folder (0700) |
| `--log` | URL | required for `post` | a receipt log: the address of a master with `MASTER_RECEIPT_LOG=on` |
| `--log-key` | 64 hex, several with commas | required | public key of the log. Get it from its operator, not from the log itself |
| `--signer` | 64 hex | all chains | `post` only: just the chain of this key |
| `--allow-http` | switch | off | plain http. **INSECURE, DEV ONLY** |

Environment: `NEXUS_REQUIRE_PQ=1` ignores records without a post-quantum signature.

## Output and exit codes

JSON on stdout: `chains`, `skipped_files` (files that are no valid record), `posted`, `proofs`, `holding`, `oldest` and
`newest` (times the log signed), `problems`.

| Problem | Meaning |
|---|---|
| `rewritten: record N of KEY` | another record stands where the witnessed one stood: the signer wrote its chain anew |
| `missing: record N of KEY` | the witnessed record is not in this folder: fetch the ledger again (`p2pai train pull`), then ask why it is gone |
| `forked: KEY` | two records at one place; nothing of this signer counts |

| Exit code | Meaning |
|---|---|
| 0 | done, all proofs hold |
| 1 | a problem, a damaged proof file, a log that cannot be reached, is not the pinned one or rewrote its history |
| 2 | wrong usage |

## Examples

```bash
# Send the newest records, then check everything.
p2pwitness post --ledger ~/.nexus/distil/ledger --witness ~/.nexus/distil/witness \
  --log https://master.example.org --log-key "$LOG_KEY"
p2pwitness check --ledger ~/.nexus/distil/ledger --witness ~/.nexus/distil/witness --log-key "$LOG_KEY"
```

A proof file can be given to other people. They put it into a folder of their own and run `check` with their copy of the
ledger.

## Security

- Only a SHA-256 leaves the machine, never a record (CWE-200). The log sees your address, and somebody who has the ledger can
  work out which record the number stands for.
- The log is not trusted: its key is pinned (CWE-345), its signature, the inclusion proof and the consistency proof are
  checked (CWE-347, NIST AU-9, AU-10), and a proof is kept only when it holds.
- https only, no redirects (CWE-319, CWE-601); answers up to 32 KiB, 30 seconds per request (CWE-400); links are refused and
  proof files are readable by their owner only (CWE-59, CWE-732).
- The log signs with Ed25519, which is not safe against a future quantum computer. The hash trees are not affected.

## Limits

One log can show different contents to different people. This is noticed only when they compare proof files. A log takes 1,000
records a day from one address by default. Dependencies: Go standard library and this module, so there is no new package to
check for CVEs.
