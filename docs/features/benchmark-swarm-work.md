# Providers take benchmark jobs from the peer network, with no gateway (NBS-36)

## 1. Overview

`p2pbench swarm-work` lets a provider benchmark a model for other people without any gateway. Jobs, witnesses, claims,
results and part records are small signed records that pass from peer to peer through the `nexus-runtime` on each machine
(nexus-engine, "benchmark records between peers", NBS-34). A provider reads what its runtime holds and works out by
itself what is open:

- **shards nobody ran yet.** A large job is cut into shards, and several providers run different ones;
- **checks.** A draw picks results that a second provider runs again;
- **tiebreaks.** When a check disagrees, another provider decides, and a wrong run is replaced.

There is no server that hands out work, collects answers or could fail: every provider applies the same rules to the
same public records and comes to the same answer. This follows the owner's rule of 2026-12-22 that benchmarking is
decentralized like the community sharing hub.

A job names what it wants measured by content id: a weights file, or a package of the community catalog that holds it. So
the same provider serves jobs that people sign themselves and jobs that a gateway offers for models listed in its hub
([gateway side](benchmark-swarm-relay.md)).

It is opt-in twice: the runtime's owner turns on "Share benchmark results" (`share_bench`), and the provider starts
this command with the model file, the benchmarks and the provider keys it accepts.

## 2. How it works

```mermaid
sequenceDiagram
    participant S as Submitter
    participant N as Peer network (nexus-runtime on each machine)
    participant A as Provider A
    participant B as Provider B
    S->>N: signed job (model content id, benchmark, tier, 2 shards, needs, share of results to check)
    A->>N: signed witness "I saw this job at time T"
    A->>N: signed claim for shard 0
    B->>N: signed claim for shard 1
    Note over A,B: each waits the settle time, then asks the shared rule who won
    A->>N: signed result, and a signed part record "this is shard 0 of the job"
    B->>N: signed result, and a signed part record "this is shard 1 of the job"
    B->>N: claim, result and part record "this checks A's result" (when B's draw wins)
    Note over N: everyone can put the shards together and sees whether the check agrees
```

### One pass

The code is in `P2P-AI-Nodes/Go`: package `benchnet` (reading), and in `internal/benchprov` `swarmplan.go` (deciding),
`swarmpkg.go` (catalog packages) and `swarmwork.go` (doing). A pass has these steps:

1. **Read and verify.** The lists of jobs, witnesses, claims, results and part records are read from the runtime on
   this machine. Every record is fetched once and verified here (content id, signature, fields, sizes). Apart from jobs,
   a record is fetched only when an admitted provider signed it. For jobs that name a package the runtime is asked for
   its signed listing.
2. **Witness.** For each new job the provider signs one witness with its own key. Witnesses give a job its place in
   the queue: its order time is the time of its k-th earliest witness (`--witnesses`; only admitted providers count, the
   submitter never does), so nobody can move a job forward by writing an early time into it.
3. **Choose** what is open, in queue order (next section).
4. **Claim.** The winner of a run is the admitted provider whose claim has the lowest rank, where rank = SHA-256 of
   `NEXUS-BENCH-RANK-V1`, the job id, the shard, the role and the provider key. Nobody can choose a rank, and every peer
   computes the same winner from the same records. After `--settle` the provider reads the claims again and goes on only
   with the runs it won.
5. **Run and publish.** The runner starts in a fresh owner-only workspace with a clean environment, exactly as for
   gateway jobs ([p2pbench](../commands/p2pbench.md)); the workspace is deleted on every path. The result must be signed
   with the provider's key, for the job's model and benchmark, and the model file is hashed again after the run. Then the
   result and its part record go to the runtime, which hands them to the peers. When the runtime does not take them at
   once (it restarts, or its store is full), they wait in memory for up to a day; the run is not done again.

### What a provider finds open

A job is considered when it is for the content id of `--model-file` (the same content id as `nexus-share cid FILE`) or
for a catalog package around this file (see below), names an offered `--suite` and, when `--pack` is set for it, that test
pack, needs no GPU and only text, fits the offered memory and the free disk above `--floor-mb`, is at most 30 days old, was
not posted by this provider and has enough witnesses. Then:

| Run | When it is open | Who may do it |
|---|---|---|
| **first run** (`primary`) | No run of a trusted provider counts for the shard | Any admitted provider except the submitter and those who ran the shard already |
| **tiebreak** | A check disagrees with a result, and neither side is larger | An admitted provider that did not run the shard |
| **check** (`verify`) | Nobody checked the result yet, and this provider's draw wins. The draw is a signature over the result, so its outcome can't be chosen; the job's `verify_permille` is the chance | The same |

- Each provider starts with the shards for which it has the best rank among the admitted providers, so providers that
  work at the same time rarely want the same shard.
- **Settings.** Shards can be put together only when they were run with the same settings (benchmark version, data,
  shots, seed and so on). The job goes on with the settings most of its shards have; a provider with other settings
  leaves it alone (`other_settings`) unless nobody went on with it for a day. A check with other settings would be about
  other questions, so it is never published (`not_comparable`).
- **Equal jobs.** Jobs for the same model, benchmark and tier are the same test. The later ones wait for the first
  (`same_test_queued`), and its score answers them all (`already_scored`), as does a score of a larger tier. A score that
  was made up to `--reuse-days` before a job was posted answers it too. If the first job stands still for a day, the next
  one starts.
- **Trust.** Only runs of admitted providers count. A provider that others contradicted `--max-strikes` times is left out,
  and when that is this provider itself, the command stops with an error: its model file, runner or settings are wrong.
- A provider signs a claim only when it can still change the outcome: not when a better-ranked one holds a live claim, not
  when another one is running already, and not when its own live claim still covers a whole run.
- A job that failed here three times within a day is left to others.

### Jobs that name a catalog package

A community hub lists models as packages. The id of a package is the content id of its signed listing (the manifest), which
names every file with its content id and size. The provider asks the runtime on its own machine for that listing, checks its
hash and signature, and takes the package for its own model only when all of this is true:

- the package is of the kind `model`;
- it holds exactly one file with a whole model (`.gguf`, `.nxm`, `.dbrt` or `.nexus`), and the content id of this file is that
  of `--model-file`;
- it holds no other weights (for example `.safetensors`, `.bin` or `.onnx`) and no other file above 64 MiB.

Then a run of the file is a run of the package, and the result names the package. Anything else is `other_model`: a package
with a second GGUF (such as a vision part, `mmproj`), a model split over several files, or a `.safetensors` model, whose
tokenizer and settings are in other files.

- **The listing must be known here.** The runtime gets listings from the hub that its owner chose. When a job names a
  package that the runtime does not know, the provider tells it to look at the hub again, at most once in ten minutes, and
  finds the package in one of the next passes. Without a hub, or in Offline Mode, only listings that were added by hand
  are known.
- **The publisher stays out.** Who published a package never runs or checks jobs for it (`own_package`), and such runs by
  others do not count.
- **Many packages around one file.** Anyone can wrap the same file again and again, each time with a new id. When three ids of
  this file (its own or packages) have a score of the same test within `--reuse-days`, further jobs count as answered
  (`already_scored`). Before that, a score of one id does not answer a job for another one.
- **The test pack.** A job can name the pack of questions by content id. The standard runner uses the pack this provider has
  for the benchmark. With `--pack gsm8k=CID` only jobs that name this pack are taken (`other_pack`), so the score is about
  the questions that were asked for. Use the same ids as the gateway's `GATEWAY_BENCH_SWARM_PACKS`.

### Which run counts

The rules are the ones of `nexus-bench` (nexus-engine, `parts.rs`, `tally.rs`, `decentral.rs`): for each shard, runs by
trusted providers come first, then the one with the best claim rank. A run that at least two others contradict is replaced
by one of these. `nexus-bench score` puts the shards of a job together into one score with one interval. The same rules
exist here in Go (`sharepkg/benchqueue.go`, `sharepkg/benchpart.go`); both read the same test cases, which the Rust code
writes. Record fields: [benchmark records](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/bench-record-formats.md) in nexus-engine.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A stranger mints keys until one wins every job, then publishes made-up scores | The admitted list is required; only runs, checks, claims and witnesses of listed keys count here | CWE-345, NIST SP 800-53 AC-3 |
| An admitted provider publishes wrong answers | A draw that nobody can choose picks results for a second run; two others outvote and replace a wrong one; after `--max-strikes` the provider is left out | CWE-345, NIST SP 800-53 SI-7 |
| A check is used against an honest result | A re-run counts only for the same shard, the same items and the same settings, from a key that is neither the producer nor the submitter, once per key; one key alone rejects nothing | CWE-345 |
| This machine itself measures wrongly | It stops when others contradicted it `--max-strikes` times, instead of going on | CWE-636 |
| One shard passes for a whole score | The producer signs which shard its result is; without all shards a job has no score | CWE-345, CWE-636 |
| One result filed for two shards | The runner's result must be new; a result named by two statements counts for neither | CWE-345 |
| A submitter runs, checks or orders its own job | Its key is excluded and its witness never counts; the provider skips its own jobs | CWE-345 |
| Made-up witnesses move a job ahead | Only admitted providers' witnesses give a job its place | CWE-345 |
| A forged or altered record | Every record is verified again at the provider (Ed25519, and ML-DSA-65 for hybrid records) | CWE-347, NIST SC-13 |
| A claim that names a provider but is signed by someone else | A claim counts only when its signer is the provider it names | CWE-290 |
| Two providers do the same run | One deterministic winner after the settle time; the run must fit inside the claim; later runs of a pass are checked again before they start | CWE-362 |
| A provider holds a run with claim after claim | After three claims for one run only its rank counts | CWE-400 |
| Copies of one job keep a provider busy | One score answers all jobs for the same test | CWE-770 |
| A flood of jobs uses up the room of a provider's key in the runtimes (5,000 records) | At most 2,000 of its own witnesses for other models and 1,000 more for its own model, 500 new ones per pass | CWE-770 |
| A flood of records fills memory, or pushes honest ones out of sight | Records of strangers are not fetched; page, record and size limits; all 50,000 records that a runtime can hold are listed | CWE-770, CWE-400 |
| A package passes for another model: same name with other weights, an extra adapter or a second model | Weights are compared by content id in a listing whose hash and signature were checked here; any doubt means another model | CWE-345, CWE-347, CWE-636 |
| A publisher scores its own package, or votes for such a score | Its key never gets a run for it, and its runs for it do not count | CWE-345 |
| Copies of one file in many packages keep a provider busy | Three scores for one file answer the rest | CWE-400 |
| Made-up package ids slow a pass down or flood the hub | At most 500 look-ups per pass, all on this machine, in random order; an unknown id is asked for again after an hour or a new look at the hub; one look in ten minutes | CWE-400, CWE-770 |
| Two of these programs share a work folder, and one deletes the other's running job when it starts | Each workspace has a lock that its program holds; only workspaces without a live lock are removed ([p2pbench](../commands/p2pbench.md)) | CWE-362 |
| A result for another model, or a model swapped during the run | Result checked for key, model content id and benchmark; the model file is hashed after every run | CWE-367, CWE-345 |
| The runner reads provider secrets, or data stays after a job | Clean environment, no shell, fresh workspace that is always deleted (owner rule: providers keep nothing) | CWE-78, CWE-459, CWE-526 |
| The token leaks, or the command is pointed at another host | Token from an owner-only file, never printed; the runtime address must be literal loopback, no proxy, no redirects | CWE-522, CWE-532, CWE-918 |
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
<64 hex of provider C>
KEYS
# 3. Start the provider (an ordinary user):
p2pbench swarm-work --token-file ~/.config/nexus/runtime-token \
  --model-file /models/qwen2.5-0.5b-instruct-q4_k_m.gguf --suite gsm8k --suite bbh \
  --key ~/bench/key/bench-ed25519.pk8 --admitted-file ~/bench/admitted.txt --witnesses 2 \
  --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR
```

- Every provider of a group should use the same admitted list, `--witnesses` and `--max-strikes`, so all of them name the
  same winners, and the same runner settings, or they can't work on the same job.
- Checks need at least two admitted providers, a decision about a disagreement at least three.
- **Update a group together.** Programs from before 2026-12-26 write no part records and run every job alone.
- **Models from a hub.** Set the hub in the runtime (NEXUS Desktop: Swarm page, Community card, "Community hub"; routes in
  nexus-engine's community sharing hub page) and turn Offline Mode off. After that new listings are found without your help.
  A runtime starts with Offline Mode on every time, unless its owner's app switches it off:
  `POST /v1/nexus/offline` with `{"offline_mode": false}`.
- To post a job, sign it with `nexus-bench queue sign-job` and hand it to the network with
  [`p2pbench swarm-publish`](../commands/p2pbench.md). `verify_permille` in the job says how many results are checked
  (200 means about one check in five for each other provider).
- The score of a job: put the records in a folder and call `nexus-bench score FOLDER --admitted KEY,KEY,KEY`.

Flags, output and exit codes: [p2pbench, swarm-work](../commands/p2pbench.md#swarm-work-nbs-36).

## 5. Dependencies

No new module; `go.mod` is unchanged (Go standard library, and this repository's `sharepkg` and `sharestore`), so no
CVE lookup of new packages was needed. It needs a `nexus-runtime` of nexus-engine on the same machine and a runner (for
example `scripts/bench/p2pbench-nexus-runner.sh`). A runtime from before part records (NBS-36) still works for jobs with
one shard; jobs with more are skipped (`runtime_without_parts`), and nothing is checked.

## 6. Limitations and known risks

- The provider must already have the model file; fetching it from the community share is not built. One program serves one
  file; start it once per file. The programs may share one `--scratch` folder.
- Packages with more than one model file, split models and `.safetensors` models are never recognized. Their jobs stay with
  a gateway's own providers.
- The job's `pack_cid` is not fetched: the runner uses the pack the provider has for that benchmark. Set `--pack` so that
  only jobs for this pack are taken; a runner of your own can also compare `NEXUS_BENCH_PACK_CID`.
- With `--reuse-days 0` only scores from after a job was posted answer it, so copies of a job cost more.
- Jobs that need a GPU or anything but text are never taken.
- Admitted providers who work together can outvote honest ones. The admitted list is the operator's decision.
- A provider could copy another one's answers and sign them as its own check. Nothing in the records shows that.
- A provider can name settings that nobody else uses; its result then stays unchecked and counts for no job with several
  shards that others work on.
- What a provider learned about its runner's settings, and runs that wait for the runtime, are kept in memory only and
  lost when the command stops.
- Clocks: witnesses and claims carry the provider's time; more than 5 minutes of difference makes records unusable.
- Checked against one real runtime on one machine, with three providers side by side. Two computers on different
  networks, and Windows or macOS, are PC checks that were not run.

## 7. Troubleshooting

| What you see | Cause and fix |
|---|---|
| `the runtime refused the token` | The token file is not the management token of the runtime on this machine |
| `other admitted providers contradicted at least N runs of this provider` | Two others measured something else, N times. Compare the model file, the quantization, the runner and its settings with theirs. When you are sure, raise `--max-strikes` |
| every job `other_model` | The job's model is neither the content id of `--model-file` (compare with `nexus-share cid FILE`) nor a package around this file, or the runtime does not know the package yet: set the hub, turn Offline Mode off and wait for the next look (ten minutes at most) |
| `own_package` | This provider published the package; others score it |
| `other_pack` | The job names other questions than `--pack` allows |
| `packages can't be looked up` | The runtime has no community catalog (too old, or without a settings folder). Jobs that name the file itself are not affected |
| `waiting_for_witnesses` | Fewer admitted providers than `--witnesses` have seen the job; wait, or lower the number for a small group |
| `other_settings`, `not_comparable` | Your runner uses another version, data set, seed or number of examples than the others. Use the same runner settings in the group |
| `same_test_queued`, `already_scored` | Another job asks for the same score; it is run once |
| `nothing_left_for_us` | You ran the open shards already, with other settings than the rest of the job |
| `runtime_without_parts` | The runtime is older than part records; update nexus-engine |
| always `lost` | Another admitted provider ranks ahead for these jobs; that is the rule working. It changes per job and shard |
| `run_failed` | The runner failed, or its result was signed with another key, was for another model, or is one that is published already; see the log line. `--runner-output` shows what the runner printed |
| `failed_before` | Three failures within a day; the job is tried again later, or by others |
| `not_published_yet` | The run is done, but the runtime did not take its records (HTTP 507: its store is full). They are sent again in the next pass |
| `the admitted list must contain this provider's own key` | Do not remove your own key; the command adds it itself |
| `needs_more_disk` | Free space under `--scratch` is below the job's need plus `--floor-mb` |

## 8. Test evidence

- Shards, checks, tiebreaks and strikes: unit tests with three providers and a stand-in runtime, the shared cases of the
  Rust and Go rules, race detector: [225359Z](../../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md).
- Real runtime and real model ([nbs-swarm-work-e2e](../commands/nbs-swarm-work-e2e.md)), with a provider that turns its
  answers around: [225406Z](../../HistoryTest/runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md).
- First version (one shard per job, no checks), 2026-12-22: unit tests
  [2026-12-22_112518Z_bench_34acd94](../../HistoryTest/runs/2026-12-22_112518Z_bench_34acd94/RUN.md), real runtime and
  model [2026-12-22_112642Z_bench_34acd94](../../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md); after the
  restore on main (the squash of PR 761 had removed this feature by mistake; PR 763 put it back)
  [2026-12-22_121658Z_bench_9797cae](../../HistoryTest/runs/2026-12-22_121658Z_bench_9797cae/RUN.md) and
  [2026-12-22_121724Z_bench_9797cae](../../HistoryTest/runs/2026-12-22_121724Z_bench_9797cae/RUN.md) (all pass).
