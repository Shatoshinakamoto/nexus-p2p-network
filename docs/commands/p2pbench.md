# `p2pbench`: opt-in benchmark provider (NBS-17)

Source: `P2P-AI-Nodes/Go/cmd/p2pbench` and `P2P-AI-Nodes/Go/internal/benchprov`. Queue side:
[benchmark queue](../features/benchmark-queue.md). Plan rows: [NETWORK-BENCHMARK-SCORING](../roadmap/NETWORK-BENCHMARK-SCORING.md).

As a provider it obeys the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`): pause, hours, `off: ["compute"]` and
free disk space.

## Purpose

Lets a machine owner donate benchmark runs. `p2pbench` measures what the host can offer (free disk above a floor,
available RAM, optional VRAM, modalities), claims a benchmark shard that fits from a gateway's queue (by default the gateway draws the provider of each shard at
random, `GATEWAY_BENCH_ASSIGN=random`; with `fifo` whoever asks first gets the oldest one), runs the
operator's runner program in a fresh workspace, submits the result digest (optionally the small result record) and
deletes the workspace. Nothing is kept after a job unless the operator opts in with `--keep-dir` (owner rule
2026-12-21). Workspaces left by a crash are removed at the next start.

Several `p2pbench` programs (`run`, `own`, `swarm-work`) may run at the same time and share one `--scratch` folder. Each
workspace has a lock file beside it (`nexus-bench-<16 hex>.lock`), which its program holds until the job is over, so a
program that starts removes what a crash left and leaves running jobs alone. Two exceptions: on a drive without file
locks (some network drives) give each program its own folder, and restart all programs together when you update from a
version before 2026-12-26, which knew no locks.

## Synopsis

```text
p2pbench run   --gateway URL --key-file FILE --scratch DIR --runner /abs/prog [--runner-arg A]... [flags]
p2pbench once  ...same flags...   # at most one shard, then exit
p2pbench check ...same flags...   # validate settings, no network (key file optional)
p2pbench host-card --model TAG --node-id ID --key FILE --result FILE... --out FILE [--valid-days N]
p2pbench swarm-publish --token-file FILE [--runtime URL] RECORD.json|FOLDER ...
p2pbench swarm-work --token-file FILE --model-file FILE --suite ID... --key FILE --runner /abs/prog --scratch DIR [flags]
p2pbench own   --model TAG --model-file FILE --suite ID... --key FILE --runner /abs/prog --scratch DIR --records DIR --out FILE [flags]
p2pbench hosts push --source URL... RECORD.json|FOLDER ...
p2pbench hosts pull --source URL... --out FOLDER [--model CID]... [--benchmark ID] [--require-pq]
p2pbench hosts keys --source URL --pin HEX
p2pbench version
```

Privileges: an ordinary user. It refuses to run as root (CWE-250): it needs only its scratch folder and the network.

## Flags

| Flag | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `--gateway` | URL | (required) | `https://host[:port]`; `http://` only to a loopback address | The gateway with `GATEWAY_BENCH=on` | No user info, path or query; the API key never goes over plain http to another host, and redirects are not followed (CWE-319) |
| `--ca-file` | path | the system's CAs | PEM file | The CA that signed the gateway's certificate, for a gateway with its own CA. No proxy from the environment is used with this option or `--pin-sha256` | Only this CA is trusted then (CWE-295) |
| `--pin-sha256` | hex | none | SHA-256 of a certificate, 64 hex digits, colons allowed; up to 4, separated by commas | Accept only a gateway with one of these certificates, as in a node's join file | Checked in addition to the CA, never instead of it (CWE-295) |
| `--key-file` | path | (required for run/once) | regular file, mode 0600 on POSIX, ≤ 1 KiB | This provider's gateway API key | Never logged, never passed to the runner (CWE-522, CWE-526) |
| `--scratch` | path | (required) | existing absolute folder (not a link) | Parent of the per-job workspaces `nexus-bench-<16 hex>` (0700) and their lock files; may be shared by several `p2pbench` programs | Only that exact name pattern is ever deleted, never a workspace in use, and links are not followed (CWE-59, CWE-362) |
| `--floor-mb` | int | 20480 | ≥ 0 | Free disk always kept for the system | Free space is measured with the unprivileged figure (statfs `Bavail`, `GetDiskFreeSpaceEx`) |
| `--ram-mb` | int | 0 | ≥ 0 | RAM offered; 0 = measure available RAM (Linux, Windows; on macOS set it) | |
| `--vram-mb` | int | 0 | ≥ 0 | Free VRAM offered; 0 = no GPU jobs | GPU display-safety rules apply to the runner |
| `--runner` | path | (required) | absolute program path | The benchmark runner (for example a script calling `nbs_adapters.py`) | Started without a shell (CWE-78) |
| `--runner-arg` | string | none | repeatable | Arguments for the runner, passed as is | No shell expansion |
| `--modality` | string | `text` | text, vision, image, video, audio, retrieval, omni; repeatable | What this host benchmarks | |
| `--pass-env` | name | none | `[A-Z_][A-Z0-9_]*`, not `NEXUS_BENCH_*`; repeatable | Extra environment variable passed to the runner | Pass only what the runner needs (CWE-526) |
| `--runner-output` | bool | false | | Also write what the runner prints to the log on standard error, one `runner: ...` line each: to find out why a run fails | The text can contain test questions and answers, so leave it off in normal use (CWE-532). Control characters are replaced; at most 2,000 lines per run (CWE-117, CWE-150, CWE-400) |
| `--run-timeout` | duration | `2h` | ≥ 1m | Longest time one shard may run; the runner is killed after it | CWE-400 |
| `--heartbeat` | duration | `1m` | ≥ 1s, below the gateway's `GATEWAY_BENCH_LEASE_SEC` | Lease heartbeat interval; a 409 stops the runner at once | |
| `--upload` | bool | false | | Also upload `result.json` (≤ 1 MiB) so the job's owner can download it (gateway needs `GATEWAY_BENCH_RESULTS_DIR`). Leases of verified or calibration jobs (NBS-18) say `upload_required` and are uploaded even without this flag; for them the runner gets the lease's `item_shard` / `item_shards` as `NEXUS_BENCH_SHARD` / `NEXUS_BENCH_SHARDS` | The gateway checks bytes against the digest |
| `--keep-dir` | path | empty | absolute folder | Opt-in copy of each `result.json` as `<sha256>.json` (0600) | Default keeps nothing |
| `--advert-key` | path | empty | regular file, mode 0600 on POSIX, Ed25519 PKCS#8 (DER as `nexus-bench` writes `bench-ed25519.pk8`, or PEM) | NBS-16: before claiming, sign and post a capability advert (free disk, RAM, VRAM, modalities, 1 slot; 1 hour, renewed every 10 minutes or when the caps grow); leases bound to another key are given back | Use the same key the runner signs results with, or the gateway refuses the uploaded record; the key stays in memory and never reaches the runner (CWE-522) |
| `--hf` | bool | true | `--hf=false` turns it off | NBS-41: take Hugging Face jobs. The pinned model is downloaded from huggingface.co into the workspace, checked, and deleted with it ([feature page](../features/benchmark-hf-provider.md)) | Off = no connection to Hugging Face, such leases are given back. Hosts, files and licences are fixed lists ([hf-provider-lists](../files/hf-provider-lists.md)) |
| `--low-priority` | bool | false | | Run the runner and everything it starts after the computer's other programs (nice 10 on Linux and macOS, "below normal" on Windows) | Keeps a computer in use responsive; it does not lower the memory a run needs |
| `--stop-with-stdin` | bool | false | | Stop as on Ctrl+C when standard input is closed. For a program that starts `p2pbench` through a pipe: it can stop it on every system, and `p2pbench` ends when that program ends in any way. With `</dev/null` it stops at once | Nothing keeps running unnoticed (CWE-404) |

Claims always send `slots: 1` (this client runs one shard at a time), so a gateway with random assignment never
draws it while it is busy.

**Sending the result.** When the gateway can't be reached or is busy, the finished result is sent up to five times with
growing pauses (5 seconds at first) while the lease is kept alive. Then, or when the gateway refuses the result, the shard
goes back to the queue at once. After a refusal this provider also asks not to get the job again, because its runner would
only make the same record once more.

**Jobs that are in the peer network too.** A gateway can offer a waiting job to peers without a server
([benchmark swarm relay](../features/benchmark-swarm-relay.md)). When such a job is handed to this program and
`--advert-key` is set, it signs who runs which shard: a claim at the start (renewed for long runs) and, with the
result, a statement which shard the result is. The gateway passes both on, so no peer runs the same shard again. The
record of the job comes with the lease and is verified here before anything is signed (CWE-347).

## host-card (NBS-45)

`p2pbench host-card` signs your own result records for one model into the
[bundle file](../files/bench-host-bundle.md) that your node sends to its gateway, so requests can choose peers by a
[minimum score](../features/minimum-score-routing.md). It uses no network. Exit codes: 0 written, 1 refused (one word
says why), 2 bad arguments or run as root.

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--model` | string | (required) | a model tag, at most 200 characters | Tag as your node serves it | Part of what is signed |
| `--node-id` | hex | (required) | 40 hex (`p2pnode --keygen KEYFILE` prints it) | The node that shows the card | The bundle is worthless on any other node (CWE-345) |
| `--key` | path | (required) | regular file, mode 0600 on POSIX, Ed25519 PKCS#8 | The key that signed the results | Kept in memory only (CWE-522) |
| `--result` | path | (required) | 1 to 64 regular files, at most 512 KiB each; repeatable | Signed result records; the newest per benchmark is used, at most 8 benchmarks | Records of another key, model or hardware are refused |
| `--valid-days` | int | 14 | 1 to 30 | Life of the card | Shorter = stale scores fade sooner (CWE-613) |
| `--out` | path | (required) | file in an existing folder | Bundle file, replaced in one step | A reader never sees half a file (CWE-367) |

Example: `p2pbench host-card --model qwen2.5:0.5b --node-id 0011...33 --key bench.pk8 --result gsm8k.json --result
mmlu-pro.json --valid-days 7 --out qwen-score.json`

## `own` (NBS-46)

`p2pbench own` scores a model **you** serve, on your machine, while the machine is idle, and keeps the bundle file that
your node shows for [minimum-score routing](../features/minimum-score-routing.md) up to date. It takes no jobs from
others. The only connection it makes is to your node's loopback status page, unless you name a `--source`.

```text
p2pbench own --model qwen2.5:0.5b --model-file /models/qwen.gguf --suite gsm8k --suite mmlu-pro --tier quick \
  --key /home/me/bench/bench-ed25519.pk8 --runner /opt/p2p/scripts/bench/p2pbench-nexus-runner.sh \
  --scratch /home/me/bench/scratch --records /home/me/bench/records --out /home/me/node/qwen-score.json \
  --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR
```

and in the node's config `"bench_host_cards": {"qwen2.5:0.5b": "qwen-score.json"}`.

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--model` | string | (required) | a model tag, at most 200 characters | Tag as your node serves it | Part of what is signed |
| `--model-file` | path | (required) | absolute, regular file | Weights behind the tag; hashed to the model CID | Hashed again after a run: a file swapped meanwhile gets no score (CWE-367) |
| `--suite` | string | (required) | a benchmark id, 1 to 8, repeatable | What to score | Checked before it reaches the runner (CWE-88) |
| `--tier` | string | `quick` | `quick`, `standard`, `full` | Passed to the runner | |
| `--key` | path | (required) | regular file, mode 0600 on POSIX, Ed25519 PKCS#8 | Key the runner signs with; signs the card too | Kept in memory only; a record by another key is refused (CWE-522, CWE-347) |
| `--node-status` | URL | `http://127.0.0.1:8081` | loopback only | The node's `status_listen` | No remote address (CWE-918) |
| `--runner`, `--runner-arg` | path, string | (required), none | absolute path; repeatable | Benchmark program and its arguments | Started without a shell (CWE-78) |
| `--pass-env` | name | none | repeatable | Variable handed to the runner | Everything else in the environment is withheld (CWE-526) |
| `--runner-output` | bool | off | | Also log what the runner prints, to find out why a run fails | Can contain test questions and answers (CWE-532) |
| `--scratch` | path | (required) | existing absolute folder, not a link | Workspaces, deleted after every run; may be shared with other `p2pbench` programs | (CWE-459, CWE-362) |
| `--floor-mb` | int | 20480 | >= 0 | Free disk that must stay | (CWE-400) |
| `--run-timeout` | duration | `2h` | >= `1m` | Longest run of one suite | (CWE-400) |
| `--records` | path | (required) | existing absolute folder, not a link | Keeps the newest signed record per suite | |
| `--out` | path | (required) | absolute file | Bundle for the node, replaced in one step | (CWE-367) |
| `--every` | duration | `168h` | `1h` to `720h` | Score again after this time | |
| `--valid` | duration | `336h` | `1h` to `720h` | Life of the card | Stale scores fade (CWE-613) |
| `--idle-for` | duration | `10m` | >= 0 | How long the node must have been idle first | |
| `--max-cpu` | number | 30 | above 0, at most 100 | CPU use below which the machine counts as idle | |
| `--source` | URL | none | `https://host[:port]`, `http://` only to loopback; repeatable, at most 16 | Sends the signed card and results to this [host score source](../features/host-score-sources.md) each time they change and after each start (which renews the card); a source that refuses or is away is asked again after an hour | What you send is public there. The node id and the tag are not sent (CWE-200) |
| `--once` | bool | off | | Score what is due, then exit | |

**When it runs.** Only when the node answers, has no job, took none since the last look, and the CPU is below
`--max-cpu`, all for `--idle-for`. While a benchmark runs it looks every 3 seconds; the first job ends the runner and
every program the runner started, and the score is tried again after the next idle time. If the node can't be asked,
nothing runs (CWE-636). It scores again when the model file, the runner setup or `--every` says so. After a failure it
waits 1 hour, then longer, up to 24 hours.

**Graphics cards.** `own` does not start a model server and does not use the graphics card itself, but the server behind
your `NBS_ENDPOINT` may. If that card also draws your screen, long runs can make the display slow: use a CPU server
or a second card, or don't use `own`.

**Windows.** Built and checked with `go vet` for Windows, not yet run there. A runner and its children are in one job object, which ends them all when the run is over, stopped, or `p2pbench` itself is ended.

Exit codes: 0 done or stopped by a signal, 1 `--once` could not score or a `--source` did not take the scores (the last
lines say why), 2 bad arguments or run as root. Real check: [nbs-own-score-e2e](nbs-own-score-e2e.md).

## `hosts` (NBS-52)

Sends providers' signed scores to servers that keep them, or fetches what those servers know
([host score sources](../features/host-score-sources.md)). Every record is verified on this computer, before it is sent
and before it is written. No key is needed or read.

| Flag | Used by | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|---|
| `--source` | all | URL | (required) | `https://host[:port]`, `http://` only to loopback; repeatable, at most 16 (`keys`: one) | A server that keeps host scores | No user info, path or query; redirects are not followed (CWE-319, CWE-601) |
| `--timeout` | all | duration | `10m` | `1s` to `1h` | Longest time for the whole call | (CWE-400) |
| arguments | `push` | paths | (required) | cards, results, bundles, or folders whose `*.json` files are looked at (not recursive) | What to send | Only what verifies is sent; links are skipped; a bundle's node id, tag and proof stay here (CWE-347, CWE-59, CWE-200) |
| `--out` | `pull` | path | (required) | a folder, made when missing, not a link | One file per record, named by its content id | Nothing in it is deleted; a name can't leave the folder (CWE-22, CWE-59) |
| `--model` | `pull` | CID | every model the source knows | repeatable, at most 100 | Which model | Records about another model are dropped (CWE-345) |
| `--benchmark` | `pull` | id | all | for example `gsm8k` | Only providers with a result on it | |
| `--require-pq` | `pull` | bool | off, or as `NEXUS_REQUIRE_PQ` says | | Take only records that also carry an ML-DSA-65 signature | Refuses what a future quantum computer could forge |
| `--pin` | `keys` | hex | (required) | 64 lowercase hex | The source's public key, from its operator | The list counts only with this key's signature and for 15 minutes (CWE-347, CWE-294) |

Output: `push` prints `{"skipped_files":N,"sources":[{"source":URL,"kept":N,"known":N,"refused":{word:N}}]}`, `pull` prints
`{"new":N,"records":N,"sources":[{"source":URL,"cards":N,"results":N,"bad":N,"error":word}]}`, `keys` prints one key per
line, the form `swarm-work --admitted-file` takes. `kept`, `known` (the source had it, or a newer one) and `refused` count
records. Exit codes: 0 done; 1 a source refused something, could not be read to
the end or sent records that do not verify (the rest is kept); 2 bad arguments or run as root.

```bash
p2pbench hosts push --source https://scores.example ~/bench/qwen-score.json
p2pbench hosts pull --source https://scores.example --source https://other.example --out ~/scores --model bafkrei...
p2pbench hosts keys --source https://scores.example --pin 3b6a...29 > admitted.txt
```

## swarm-publish (NBS-36)

Hands signed result records to the benchmark peer network through a `nexus-runtime` on this machine that has
`share_bench` on. From there they pass from peer to peer, so they do not depend on one gateway
([benchmark swarm relay](../features/benchmark-swarm-relay.md)).

| Flag | Type | Default | Meaning | Security |
|---|---|---|---|---|
| `--token-file` | path | required | Owner-only file with the runtime's management token | Refused when group or others can read it; never printed (CWE-522) |
| `--runtime` | URL | `http://127.0.0.1:11436` | The runtime on this machine | Literal loopback address only, no proxy, no redirects (CWE-918) |
| arguments | paths | required | Record files, or folders whose `*.json` files are looked at (not recursive, 1,000 files at most) | Only files that verify as result records are sent; symlinks and files over 256 KiB are skipped (CWE-347, CWE-59) |

Output: one line `{"sent":N,"skipped":M}`. Exit codes: 0 done, 1 the runtime could not be used (unreachable, token
refused, sharing off), 2 bad flags. Everything sent is public to every peer that shares benchmark records.

```bash
p2pbench swarm-publish --token-file ~/.config/nexus/runtime-token ~/bench/records
```

## swarm-work (NBS-36)

Takes benchmark jobs straight from the benchmark peer network, through the `nexus-runtime` on this machine, with no
gateway: witnesses new jobs, claims open runs for `--model-file` (shards nobody ran, checks of other providers' results,
tiebreaks), does a run only when the shared rule names this provider the winner, and publishes the signed result with a
signed statement which shard it is or what it checks
([providers take jobs from the peer network](../features/benchmark-swarm-work.md)).

| Flag | Type | Default | Allowed | Meaning | Security |
|---|---|---|---|---|---|
| `--runtime` | URL | `http://127.0.0.1:11436` | loopback | The runtime on this machine | Literal loopback address only, no proxy, no redirects (CWE-918) |
| `--token-file` | path | required | absolute | Owner-only file with the runtime's management token | Refused when group or others can read it; never printed (CWE-522) |
| `--model-file` | path | required | absolute, regular file | The weights file this provider benchmarks | Hashed before and after every run (CWE-367). Only jobs for its content id are taken, or for a [catalog package](../features/benchmark-swarm-work.md#jobs-that-name-a-catalog-package) that holds this file and no other weights (CWE-345) |
| `--suite` | text, repeatable | required | registered benchmarks, at most 32 | Benchmarks this provider runs | Unknown names stop the command |
| `--pack` | `suite=CID`, repeatable | any pack | one per `--suite`; the content id of a signed test pack (`nexus-share cid PACK/pack.json`) | Take jobs for this benchmark only when they name this pack. Set it to the pack your runner uses, and to the same ids as the gateway's `GATEWAY_BENCH_SWARM_PACKS` | Without it a score can be about other questions than the job names (CWE-345) |
| `--key` | path | required | owner-only Ed25519 PKCS#8 | Signs witnesses and claims; the runner must sign results with the same key | A result signed with another key is not published (CWE-345) |
| `--admitted` | 64 lowercase hex, repeatable | none | at most 1,024 with the file | Public key of a provider whose witnesses, claims, runs and checks count | Without the list anyone could win; own key is always added (CWE-345) |
| `--admitted-file` | path | none | at most 128 KiB | One admitted key per line, `#` starts a comment | A damaged line stops the command instead of changing the list silently (CWE-20) |
| `--witnesses` | number | 1 | 1 to 64 | Admitted providers that must have seen a job before it counts as queued | The submitter's witness never counts; use 2 or more in a larger group |
| `--max-strikes` | number | 3 | 0 to 1000 | Leave a provider out after others contradicted this many of its runs, and stop when that is this provider itself | 0 switches it off: then a provider that lies again and again keeps winning runs (CWE-345) |
| `--reuse-days` | days | 30 | 0 to 90 | A score of the same test (or a larger tier) that is at most this much older than a job answers it | 0: only scores from after the job was posted. A small number lets copies of a job cost more computing time (CWE-770) |
| `--runner`, `--runner-arg`, `--pass-env`, `--runner-output` | as for `run` | | | The benchmark runner | Absolute path, no shell, clean environment (CWE-78, CWE-526) |
| `--scratch` | path | required | absolute, existing folder | Workspaces, deleted after each run; may be shared with other `p2pbench` programs | Owner rule: providers keep nothing (CWE-459, CWE-362) |
| `--floor-mb` | MiB | 20480 | 0 or more | Free disk that must stay for the system | |
| `--ram-mb` | MiB | 0 | 0 or more | Memory offered; jobs that need more are skipped (0: no limit) | |
| `--run-timeout` | duration | 50m | 1m or more | Longest time one job may run | With `--settle` it must fit inside `--claim-for` (CWE-362) |
| `--claim-for` | duration | 1h | 1m to 1h | Life of a claim | |
| `--settle` | duration | 2m | 0 or more | Wait after claiming, so other providers' claims can arrive | Too short on a slow network risks two providers running one job |
| `--max-jobs` | number | 1 | 1 to 16 | Runs per pass (shards, checks and tiebreaks) | |
| `--every` | duration | 1m | 10s to 1h | Pause between passes | |
| `--once` | switch | off | | One pass, then exit | |

Output: one JSON line per pass that saw jobs or published runs:

| Field | Type | Meaning |
|---|---|---|
| `jobs` | number | Verified jobs the runtime holds |
| `witnessed` | number | Jobs this provider newly said it saw |
| `ran` | list | Ids of the jobs it published a run for |
| `runs` | list | The same runs: `{"job","shard","role","result_cid"}`; `role` is `primary`, `verify` or `tiebreak` |
| `lost` | list | Jobs whose open runs other admitted providers hold |
| `skipped` | object | Job id to the reason why nothing was done for it |
| `struck` | list | Admitted keys that are left out because of `--max-strikes` (missing when there are none) |
| `refused` | number | Records that did not verify |

Reasons: `own_job`, `other_model`, `own_package`, `other_pack`, `suite_not_offered`, `bad_age`, `needs_gpu_or_other_modality`, `needs_more_memory`,
`needs_more_disk`, `waiting_for_witnesses`, `runtime_without_parts`, `already_scored`, `same_test_queued`, `already_done`,
`nothing_left_for_us`, `other_settings`, `failed_before`, `claim_failed`, `run_failed`, `not_comparable`,
`not_published_yet` ([what they mean](../features/benchmark-swarm-work.md#7-troubleshooting)). Log lines go to standard
error.

Environment variables: `NEXUS_REQUIRE_PQ=1` refuses records without the ML-DSA-65 signature. The runner gets the
`NEXUS_BENCH_*` variables, here also `NEXUS_BENCH_PACK_CID` (content id of the test pack the job names; a runner can
compare it with the pack it has), and what `--pass-env` names. It is not told that a run is a check.

Exit codes: 0 done or stopped by a signal, 1 `--once` could not do the pass (the runtime could not be used, or others
contradicted this provider), 2 bad flags or run as root. Never run on Windows or macOS (built and checked with `go vet`
for Windows).

```bash
# basic: one pass, to see what the network holds for this model
p2pbench swarm-work --once --token-file ~/.config/nexus/runtime-token --model-file /models/m.gguf --suite gsm8k \
  --key ~/bench/key/bench-ed25519.pk8 --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench
# common: keep working, two providers in the group
p2pbench swarm-work --token-file ~/.config/nexus/runtime-token --model-file /models/m.gguf --suite gsm8k --suite bbh \
  --key ~/bench/key/bench-ed25519.pk8 --admitted-file ~/bench/admitted.txt --witnesses 2 \
  --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench --pass-env NBS_ENGINE --pass-env NBS_KEY_DIR
# jobs that a gateway offers for models of its hub, only with the test pack that this provider has
p2pbench swarm-work --token-file ~/.config/nexus/runtime-token --model-file /models/m.gguf --suite gsm8k \
  --pack gsm8k=bafkrei... --key ~/bench/key/bench-ed25519.pk8 --admitted-file ~/bench/admitted.txt \
  --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench --pass-env NBS_ENGINE --pass-env NBS_KEY_DIR
# advanced: short jobs on a small machine
p2pbench swarm-work --token-file ~/.config/nexus/runtime-token --model-file /models/m.gguf --suite gsm8k \
  --key ~/bench/key/bench-ed25519.pk8 --admitted-file ~/bench/admitted.txt --ram-mb 4096 --floor-mb 10240 \
  --run-timeout 20m --claim-for 30m --settle 1m --every 5m --runner /opt/nexus/p2pbench-nexus-runner.sh --scratch /var/tmp/p2pbench
```

## Vault commands (NBS-19)

`p2pbench vault-key --out FILE` writes a new X25519 vault key (64 hex, created new, mode 0600) and prints
`{"vault_public_key": "<64 hex>"}`; give the public key to the master admin who releases a sealed pack to your job.
`p2pbench vault-open --key FILE --envelope FILE --pack ID --job ID --out FILE` opens the envelope from the master's
release (`POST /v1/master/admin/bench/vault/release` in the private master repository) and writes the sealed items (created new,
mode 0600). Put `--out` inside the job's workspace so it is deleted with it.

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--out` | path | (required) | new file | Key file (vault-key) or items file (vault-open) | Created new (never overwritten), owner-only (CWE-732) |
| `--key` | path | (required for vault-open) | regular file, mode 0600 on POSIX, 64 hex | This provider's X25519 vault key | Never printed (CWE-532) |
| `--envelope` | path | (required for vault-open) | regular file ≤ 130 MiB | The master's release answer | Strict JSON, unknown fields refused (CWE-20) |
| `--pack`, `--job` | string | (required for vault-open) | 64 hex; `[a-z0-9_-]{1,64}` | The pack and job you expect | An envelope for another pack or job is refused (`wrong_pack_or_job`); both are also bound into the key and the AES-GCM AAD (CWE-345) |

Errors (exit 1): `bad_envelope`, `wrong_pack_or_job`, `cannot_open` (another key, or a changed byte), `digest_mismatch`,
key-file errors, `out_exists_or_unwritable`. Both commands refuse root (exit 2). Crypto: X25519 + HKDF-SHA256 +
AES-256-GCM from the Go standard library; tests open a real envelope made by the master's TypeScript code
([2026-12-22_065902Z_bench_ef8b95f](../../HistoryTest/runs/2026-12-22_065902Z_bench_ef8b95f/RUN.md)).

## The runner contract

The runner starts in the workspace, which is also its home folder and its folder for temporary files (`HOME`, `TMPDIR`,
`TEMP`, `TMP`, and for Windows programs `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`), so what it leaves there goes away with the
job. Of the other variables it gets only `PATH`, those named by `--pass-env`
and: `NEXUS_BENCH_WORKSPACE`, `NEXUS_BENCH_JOB`, `NEXUS_BENCH_SHARD`, `NEXUS_BENCH_SHARDS`, `NEXUS_BENCH_MODEL_CID`,
`NEXUS_BENCH_SUITE`, `NEXUS_BENCH_TIER` (all validated by pattern before use). `NEXUS_BENCH_MODEL_CID` is the id that the
job names and that the result must name: that of a weights file, or that of a catalog package around it. A job from the
peer network adds `NEXUS_BENCH_PACK_CID`, the content id of the test pack it asks for. For a Hugging Face job (NBS-41) it also
gets `NEXUS_BENCH_MODEL_DIR` (the verified download, `<workspace>/model`), `NEXUS_BENCH_HF_REPO` and
`NEXUS_BENCH_HF_REVISION`; it must benchmark that folder, and must not turn on `trust_remote_code`. For other jobs it
fetches the model itself. It fetches the pack, runs the
shard and writes `result.json` (a regular file, not a link) in the workspace: normally the signed
`nexus-bench-result-v1` record from `nexus-bench sign-result`. Exit 0 = success; exit 3 = this
host will never run this kind of job (the gateway stops offering it here); any other code = failed, the shard goes back
to the queue. Its output goes to `runner.log` in the
workspace (capped at 1 MiB) and is deleted with it; to see it, start `p2pbench` with `--runner-output`.

## Exit codes and output

Ctrl+C, SIGTERM and SIGHUP (a closed terminal) stop the job, give the shard back and delete the workspace. So does the end of
standard input with `--stop-with-stdin`. After every job the runner's leftover child processes are ended too.

0 success (or idle for `once`); 1 a job failed (`once`); 2 bad arguments, bad config or running as root. Log lines go
to stderr and name only job ids, shard numbers and byte counts.

`run` says `connected; the gateway has no work for this computer now` once, and again after a finished shard or an error. A
refusal names the usual cause: an unknown API key (HTTP 401), a key that may not take part (403), or a gateway without a
benchmark queue (404).

## Examples

```sh
# Basic: check the settings
p2pbench check --gateway https://gw.example --scratch /srv/bench --runner /opt/bench/run-shard.sh
# Common: run forever for text benchmarks, keep 50 GiB free
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --floor-mb 51200 --runner /opt/bench/run-shard.sh --modality text
# No Hugging Face downloads on this machine
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --runner /opt/bench/run-shard.sh --hf=false
# Hugging Face jobs with the ready-made runner: docs/commands/p2pbench-nexus-hf-runner.md
# Advanced: a GPU host, result upload, pass the runner its Hugging Face token variable
p2pbench run --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --vram-mb 22000 --modality text --modality vision --upload --pass-env HF_TOKEN \
  --runner /opt/bench/run-shard.sh --runner-arg --threads --runner-arg 8
# A gateway with its own CA (both values are in the join file of a node), on a computer that somebody works on
p2pbench run --gateway https://gw.home:8443 --ca-file ~/.config/p2pbench/ca.crt --key-file ~/.config/p2pbench/key \
  --scratch /srv/bench --runner /opt/bench/run-shard.sh --low-priority
# A run fails and says only "exit status 1": show what the runner prints, for one shard
p2pbench once --gateway https://gw.example --key-file ~/.config/p2pbench/key --scratch /srv/bench \
  --runner /opt/bench/run-shard.sh --runner-output
```

## Test evidence

- Unit tests: `go test -race ./internal/benchprov` (5 tests: keep-nothing on success, failure and lost lease; release
  before running a shard that does not fit; no inherited secrets; linked `result.json` and hostile leases refused;
  stale-workspace sweep touches only its own names and never follows links; config checks).
- End to end: `scripts/real/nbs_provider_e2e.sh` with a real gateway, `p2pbench` as a non-root user and the NEXUS
  adapters on the native runtime: [`HistoryTest/runs/2026-12-21_113729Z_bench_e074ef1`](../../HistoryTest/runs/2026-12-21_113729Z_bench_e074ef1/RUN.md) (pass).

- Hugging Face jobs: [unit tests](../../HistoryTest/runs/2026-12-22_075440Z_bench_948f2ae/RUN.md) and [one live download](../../HistoryTest/runs/2026-12-22_075451Z_bench_948f2ae/RUN.md).

- `swarm-publish` against a real nexus-runtime: [2026-12-22_095813Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md); unit tests: [2026-12-22_095819Z_bench_1290ad8](../../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md).

- `swarm-work`: [unit tests](../../HistoryTest/runs/2026-12-22_112518Z_bench_34acd94/RUN.md) and
  [a real runtime with a real model](../../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md).

**Tests that do not run on Windows, by design.** `TestHFSigtermMidDownload` sends SIGTERM to a second process, which
Windows does not have (the stop paths that do not need a signal are tested by the cancelled-download cases).
`TestWorkspaceNoticesThatItsLockIsGone` deletes an open lock file, which Windows does not allow, so the case cannot
arise there. `stop_unix_test.go` (process groups, nice value) has its own Windows counterpart, `stop_windows_test.go`
(job object, priority class). `TestHFLive` downloads from Hugging Face and runs only when asked for.

## Limitations

- Needs and caps are self-stated; NBS-16 derives needs from model and pack sizes and checks signed adverts.
- After "too many requests" (HTTP 429) `p2pbench` waits as long as Hugging Face says, at most 5 minutes and twice per
  request, and keeps the lease alive meanwhile.
- A Hugging Face job that failed for a passing reason (network, unknown CDN host, full disk) goes back to the head of the
  queue and may be offered to this provider again; a declined one (licence, exit code 3) is not ([details](../features/benchmark-hf-provider.md#6-limitations-and-known-risks)).
- Except for Hugging Face jobs, fetching the model is the runner's job, and so is the pack; the provider client does not yet use the community block exchange.
- On macOS available RAM is not measured: set `--ram-mb`.
