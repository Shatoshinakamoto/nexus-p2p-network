# Providers take benchmark jobs from the peer network, with no gateway (NBS-36)

## 1. Overview

`p2pbench swarm-work` lets a provider benchmark a model for other people without any gateway. Jobs, witnesses, claims
and results are small signed records that pass from peer to peer through the `nexus-runtime` on each machine
(nexus-engine, "benchmark records between peers", NBS-34). A provider reads the jobs its runtime holds, takes the ones
for the model file it has, and publishes the signed result the same way. If one gateway is down, nothing stops: this
follows the owner's rule of 2026-12-22 that benchmarking is decentralized like the community sharing hub.

It is opt-in twice: the runtime's owner turns on "Share benchmark results" (`share_bench`), and the provider starts
this command with the model file, the benchmarks and the provider keys it accepts.

## 2. How it works

```mermaid
sequenceDiagram
    participant S as Submitter
    participant N as Peer network (nexus-runtime on each machine)
    participant P as Provider (p2pbench swarm-work)
    S->>N: signed job (model content id, benchmark, needs, posted time)
    P->>N: read jobs, witnesses, claims, results
    P->>N: signed witness "I saw this job at time T"
    P->>N: signed claim (only when it can still win)
    Note over P: wait the settle time, then ask the shared rule who won
    P->>P: winner only: run the benchmark in a fresh workspace, delete it
    P->>N: signed result
```

One pass (`internal/benchprov/swarmwork.go`, `SwarmWork.Pass`):

1. **Read and verify.** Every job, witness, claim and result is fetched from the runtime on this machine and verified
   again here (signature, fields, sizes). Records that do not verify are counted as `refused` and never used.
2. **Witness.** For each new job the provider signs one witness with its own key. Witnesses give a job its place in
   the queue: the job's order time is the time of its k-th earliest witness (`--witnesses`, the submitter's own
   witness never counts), so a submitter cannot move its job forward by writing an early time into it.
3. **Choose.** A job is considered only when it is for the content id of `--model-file` (the same content id as
   `nexus-share cid FILE`), names an offered `--suite`, has one shard, needs no GPU and only text, fits the offered
   memory and the free disk above `--floor-mb`, is at most 30 days old, was not posted by this provider, has enough
   witnesses, and has no result yet. A result for the same model and benchmark made at or after the job's posted time
   (5 minutes of clock difference allowed) answers the job. The report names the reason for every job not considered.
4. **Claim.** Jobs are walked in queue order. The winner of a job is the admitted provider whose claim has the lowest
   rank, where rank = SHA-256 of `NEXUS-BENCH-RANK-V1`, the job id, shard, role and the provider key. Nobody can
   choose a rank, and every peer computes the same winner from the same records. The provider signs a claim only when
   it can still change the outcome: not when a better-ranked admitted provider already holds a live claim, and not
   when its own live claim still covers a whole run.
5. **Run and publish.** Only the winner runs. The runner starts in a fresh owner-only workspace with a clean
   environment, exactly as for gateway jobs ([p2pbench](../commands/p2pbench.md)); the workspace is deleted on every
   path. The result must be signed with the provider's key, for the job's model and benchmark, and the model file is
   hashed again after the run. Then the result goes to the runtime, which hands it to the peers.

The claim rule exists twice: in Rust (`nexus-bench`, `decentral.rs`) and in Go (`sharepkg/benchqueue.go`:
`VerifyBenchClaim`, `BenchClaimRank`, `BenchClaimWinner`). Both read the same vectors.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A stranger mints keys until one wins every job, then publishes made-up scores | The admitted list is required; only listed provider keys can win here | CWE-345, NIST SP 800-53 AC-3 |
| A submitter runs or orders its own job | Its key is excluded from winning and its witness never counts; the provider skips its own jobs | CWE-345 |
| A forged or altered record | Every record is verified again at the provider (Ed25519, and ML-DSA-65 for hybrid records) | CWE-347, NIST SC-13 |
| A claim that names a provider but is signed by someone else | A claim counts only when its signer is the provider it names | CWE-290 |
| Two providers run the same job | One deterministic winner after the settle time; the run must fit inside the claim | CWE-362 |
| A result for another model, or a model swapped during the run | Result checked for key, model content id and benchmark; the model file is hashed before and after | CWE-367, CWE-345 |
| The runner reads provider secrets, or data stays after a job | Clean environment, no shell, fresh workspace that is always deleted (owner rule: providers keep nothing) | CWE-78, CWE-459, CWE-526 |
| The token leaks, or the command is pointed at another host | Token from an owner-only file, never printed; the runtime address must be literal loopback, no proxy, no redirects | CWE-522, CWE-532, CWE-918 |
| A flood of records fills memory or the network | Page, record and count limits when reading; one witness per job; no repeated claims | CWE-770, CWE-400 |
| Running with more rights than needed | The command refuses to run as root | CWE-250 |
| GPU work without the person's yes | Jobs that need VRAM or another modality are never taken by this command | owner rule 2026-12-01 |

Formal compliance with any of the named standards needs an assessment; these are the controls in the code.

## 4. How to use it

```bash
# 1. In the desktop app turn on "Share benchmark results", or: nexus-runtime swarm set share_bench on
# 2. Collect the public keys of the providers you accept (yours is added by the command):
cat > ~/bench/admitted.txt <<'KEYS'
# providers of our group, one 64-hex Ed25519 public key per line
<64 hex of provider B>
KEYS
# 3. Start the provider (an ordinary user):
p2pbench swarm-work --token-file ~/.config/nexus/runtime-token \
  --model-file /models/qwen2.5-0.5b-instruct-q4_k_m.gguf --suite gsm8k --suite bbh \
  --key ~/bench/key/bench-ed25519.pk8 --admitted-file ~/bench/admitted.txt --witnesses 2 \
  --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR
```

Every provider of a group should use the same admitted list and the same `--witnesses`, so all of them name the same
winner. Flags, output and exit codes: [p2pbench, swarm-work](../commands/p2pbench.md#swarm-work-nbs-36).

## 5. Dependencies

No new module; `go.mod` is unchanged (Go standard library, and this repository's `sharepkg` and `sharestore`), so no
CVE lookup of new packages was needed. It needs a `nexus-runtime` of nexus-engine with NBS-34 on the same machine and
a runner (for example `scripts/bench/p2pbench-nexus-runner.sh`).

## 6. Limitations and known risks

- One shard per job only; jobs with more shards are skipped (`sharded`).
- The verification re-run of a sample of results (role `verify`) is not taken here yet.
- The provider must already have the model file; fetching it from the community share is not built.
- The job's `pack_cid` is not fetched: the runner uses the pack the provider has for that benchmark.
- Jobs that need a GPU or anything but text are never taken.
- A result is only as trustworthy as its signer. Readers decide which provider keys they trust
  (`bench_known_keys` in the runtime, the admitted list here).
- Clocks: witnesses and claims carry the provider's time; more than 5 minutes of difference makes records unusable.
- Checked against one real runtime on one machine. Two computers on different networks, and Windows or macOS, are
  PC checks that were not run.
- A gateway's own queued jobs are not handed to the peers yet (NBS-35).

## 7. Troubleshooting

| What you see | Cause and fix |
|---|---|
| `the runtime refused the token` | The token file is not the management token of the runtime on this machine |
| every job `other_model` | The job's model content id is not the content id of `--model-file`; compare with `nexus-share cid FILE` |
| `waiting_for_witnesses` | Fewer peers than `--witnesses` have seen the job; wait, or lower the number for a small group |
| always `lost` | Another admitted provider ranks ahead for these jobs; that is the rule working. It changes per job |
| `run_failed` | The runner failed, or its result was signed with another key or was for another model; see the log line |
| `the admitted list must contain this provider's own key` | Do not remove your own key; the command adds it itself |
| `needs_more_disk` | Free space under `--scratch` is below the job's need plus `--floor-mb` |

## 8. Test evidence

- Unit tests (claim rules against vectors written by the real `nexus-bench`: 9 claims, 5 ranks, 14 winner cases; the
  work loop with a fake runtime; the command's flags; whole node Go module, race detector on the three packages):
  [2026-12-22_112518Z_bench_34acd94](../../HistoryTest/runs/2026-12-22_112518Z_bench_34acd94/RUN.md) (pass).
- Real runtime and real model ([nbs-swarm-work-e2e](../commands/nbs-swarm-work-e2e.md)): one job left to a
  better-ranked rival, one won, 4 real GSM8K questions answered by Qwen2.5-0.5B on the native runtime, result
  published; `nexus-bench` verified every record and named the same order and winners:
  [2026-12-22_112642Z_bench_34acd94](../../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md) (pass).
- After the restore on main (the squash of PR 761 had removed this feature by mistake; PR 763, `9797caee6`, put it
  back): race tests of the three packages and `go vet` for Windows
  [2026-12-22_121658Z_bench_9797cae](../../HistoryTest/runs/2026-12-22_121658Z_bench_9797cae/RUN.md) (pass), and the
  same real end-to-end check with `p2pbench` built from that commit
  [2026-12-22_121724Z_bench_9797cae](../../HistoryTest/runs/2026-12-22_121724Z_bench_9797cae/RUN.md) (pass).
