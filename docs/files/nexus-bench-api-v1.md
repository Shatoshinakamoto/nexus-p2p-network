# `nexus-bench-api-v1`: the developer benchmark answer for Hugging Face models (NBS-39)

**What it is.** The JSON body returned by `POST /v1/bench/hf` and `GET /v1/bench/hf/{job}` on a gateway with
`GATEWAY_BENCH=on` and `GATEWAY_BENCH_HF=on` (code: `P2P-AI-Gateways/Go/internal/gateway/bench_hf.go`; feature page:
[benchmark queue, "Developer API for Hugging Face models"](../features/benchmark-queue.md#developer-api-for-hugging-face-models-nbs-39)).
Developers and their tools read it; nothing in the gateway reads it back. Plan: nexus-engine
`docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md` section 8.8. Added 2026-12-22 (owner request 2026-12-22 07:24Z).

**Versioning.** `format` is always `"nexus-bench-api-v1"`. Fields may be added within v1; a field is never renamed,
removed or given another meaning without a new format string. Clients must ignore fields they do not know.

## Request (`POST /v1/bench/hf`)

Strict allow-list; any other key is refused with 400 (CWE-20). Body at most 4 KiB.

| Key | Type | Required | Allowed values | Meaning |
|---|---|---|---|---|
| `repo` | string | yes | `^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`, no `..` | Hugging Face model id `owner/name` |
| `revision` | string | no (default `main`) | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no `..` (a branch, a tag or a 40-hex commit) | What to pin; the gateway resolves it to a full commit |
| `suite` | string | yes | `^[a-z0-9][a-z0-9-]{0,63}$` | Benchmark suite id, the same ids as `POST /v1/bench/jobs` |
| `tier` | string | no (default `quick`) | `quick`, `standard`, `full` | Benchmark tier (Quick = 1 shard, Standard 4, Full 16) |

There is no URL field: the gateway only ever asks the fixed host `https://huggingface.co` (CWE-918).

## Answer

| Field | Type | Meaning |
|---|---|---|
| `format` | string | `"nexus-bench-api-v1"` |
| `repo` | string or null | The repo id as asked. Null only when the stored model details are missing or damaged; the same POST restores them |
| `revision` | string or null | The pinned 40-hex commit (same null rule) |
| `files` | array or null | The pinned weight files `{path, sha256, size}`, sorted by path; `.safetensors` and `.gguf` only, never pickle (same null rule) |
| `model_cid` | string | CIDv1 (raw codec, sha2-256, base32 `bafkrei...`) of the canonical manifest below: the model's identity in the queue |
| `job` | string | Queue job id `bj_<32 hex>`; idempotent per API key, repo, commit, suite and tier |
| `suite`, `tier` | string | As asked (tier defaulted) |
| `status` | string | Queue state: `queued`, `running`, `verifying`, `submitted` (no verification on this gateway), `done`, `needs_attention`, `cancelled` |
| `queue` | object | `{position, eta_s}`: shards ahead of this job and an ETA in seconds; each is null when not known (finished job, or fewer than 3 measured shards for the ETA) |
| `shards` | object | `{total, finished}`: primary shards of the job, and how many have a result |
| `score` | object or null | One score over all shards (below); null until every shard is in and the shards may be combined |
| `refusals` | int | How many providers said they will not run this job (their licence rule, switched off, no runner for it) since the gateway started. A high number with `status: queued` means the job may never run |
| `results` | array | One entry per finished primary shard (below); empty until a provider submits |
| `imported` | array | Published results imported with citations (NBS-23 / engine plan section 6); always empty in this version |
| `records_url` | string | The queue job view (`GET /v1/bench/jobs/{id}`) with the signed receipt and verification details |
| `receipt` | object | The gateway's signed submission receipt `{gateway_id, key_id, signature, public_key, domain}` (verify with `VerifyBenchReceipt`) |

`results[]` entries:

| Field | Type | Meaning |
|---|---|---|
| `benchmark` | string | Suite id |
| `tier` | string | Tier |
| `shard` | int | Primary shard index |
| `result_sha256` | string | SHA-256 of the signed result record that stands for this shard (after an NBS-18 correction, the agreeing re-run's) |
| `result_bytes` | int | Size of that record |
| `verified` | string | `unverified` (no verification on this job), or the NBS-18 verdict: `unsampled`, `pending`, `verified`, `disputed`, `corrected`, `needs_attention`, `calibration_ok`, `calibration_failed` |
| `record_url` | string | `GET /v1/bench/jobs/{id}/shards/{n}/result`: the record bytes, when `GATEWAY_BENCH_RESULTS_DIR` is set (verify and score them offline with `nexus-bench verify` / `nexus-bench score`) |
| `signer_key` | string | Ed25519 key (hex) that signed the record; before the record is read, the advertised node key when the lease was bound to one |
| `score_status` | string | `ok`, or why there is no score: `no_record` (record not on this gateway), `invalid_record` (signature or form), `other_model`, `other_benchmark` |
| `score` | object or null | The score inside the signed record, only with `score_status: "ok"` (next table) |

`results[].score`. Values are whole numbers in millionths, so `510000` means 0.51:

| Field | Type | Meaning |
|---|---|---|
| `value_micro` | int | The shard's score |
| `se_micro` | int or null | Standard error of that score over its questions, calculated by this gateway from the signed item scores. Null when the record has fewer than two items or no usable item list: unknown, not zero |
| `text` | string | The score with its standard error, `0.510(50)` = 0.510 with an error of 0.050; without a known error only the value |
| `ci_low_micro`, `ci_high_micro` | int or null | 95 % interval stated by the producer; both null when the record has none |
| `n_items` | int | Questions or tasks scored |
| `benchmark_version`, `data_sha256` | string | Which version and which exact item set |
| `hardware` | string | What the provider says it ran on. Provider text: cut to 128 printable characters, escape it before showing it as HTML |
| `created_at` | string | UTC time in the record |
| `post_quantum` | bool | Signed with Ed25519 and ML-DSA-65, not Ed25519 alone |

`results[].repeats` (only when a second provider ran the same shard again and agreed, OMS-N3): `{runs, mean_micro,
se_micro, text}`, the mean and standard error over those independent runs. `se_micro` of the score says how much another
set of questions would move it; `repeats.se_micro` says how much another run moves it. A run that the tie-break found
wrong is not counted, so the shown spread is a lower bound. Shards in doubt have no `repeats`.

Top-level `score`: `{value_micro, se_micro, text, n_items, benchmark, benchmark_version, data_sha256, method}`. `method` is `item_mean`:
the mean over every item of every shard. It stays null when a shard is missing, a verdict puts a record in doubt
(`pending`, `disputed`, `needs_attention`, `calibration_failed`), the shards used another benchmark version or item set,
or a record's value is not the mean of its items. It has no interval; `se_micro` is the standard error over all items.

**What a score proves.** The signature proves who made the record and that nobody changed it. It does not prove that the
run was honest: look at `verified`, and only `verified` or `corrected` mean that a second provider got the same answers.
Type scores and the universal score over several benchmarks still come from `nexus-bench score`.

## Canonical manifest and model CID

```json
{"repo":"HuggingFaceTB/SmolLM2-135M-Instruct","revision":"12fd25f77366fa6b3b4b768ec3050bf629380bac","files":[{"path":"model.safetensors","sha256":"5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c","size":269060552}]}
```

Exactly these bytes (keys in this order, no spaces, files sorted by path, Go `encoding/json` string escaping) are
hashed with SHA-256 and written as a CIDv1: bytes `0x01 0x55 0x12 0x20` + digest, lowercase base32 without padding,
prefixed `b`: `bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy` for the example above (checked by the gateway's
and the provider's code). The same commit therefore always gives the same `model_cid`. The commit also pins every non-weight file
(config, tokenizer), because a git commit fixes its whole tree; providers fetch by commit and check every weight file's
SHA-256 before loading (plan 8.8). The CID itself covers only the listed weight files; what pins the others is in
[hf-provider-lists](hf-provider-lists.md#what-pins-each-file-and-what-does-not).

## The lease object `hf` (NBS-41)

A claim answer (`POST /v1/bench/claim`) for a Hugging Face job carries one extra field, `hf`: the canonical manifest as
an object. Read by `p2pbench` (`P2P-AI-Nodes/Go/internal/benchprov/hf.go`), written by the gateway
(`bench_hf_store.go`). `upload_required` is always true on these leases. A job whose stored manifest is missing or
changed is not leased.

| Key | Type | Rule checked by the provider |
|---|---|---|
| `repo` | string | the repo pattern above |
| `revision` | string | exactly 40 lowercase hex characters; a branch or tag is refused |
| `files` | array, 1-10,000 | `{path, sha256, size}`: strictly sorted by path, no two names that differ only in letter case, `.safetensors` or `.gguf`, safe relative path, 64 hex, 1 byte to 2 TiB |

The provider encodes these three fields again and refuses the lease unless the CID equals the lease's `model_cid`. A
claim answer may be at most 4 MiB. Leases of other jobs have no `hf`.

## Example

```sh
curl -s -H "Authorization: Bearer $KEY" -d '{"repo":"HuggingFaceTB/SmolLM2-135M-Instruct","suite":"gsm8k"}' \
  https://gw.example/v1/bench/hf
```

```json
{
  "format": "nexus-bench-api-v1",
  "repo": "HuggingFaceTB/SmolLM2-135M-Instruct",
  "revision": "12fd25f77366fa6b3b4b768ec3050bf629380bac",
  "files": [{"path": "model.safetensors", "sha256": "5af571cb...68ab8c", "size": 269060552}],
  "model_cid": "bafkrei...",
  "job": "bj_0f3c...",
  "suite": "gsm8k",
  "tier": "quick",
  "status": "submitted",
  "queue": {"position": null, "eta_s": null},
  "results": [{"benchmark": "gsm8k", "tier": "quick", "shard": 0, "result_sha256": "9e1d...", "result_bytes": 5321,
               "verified": "unverified", "signer_key": "5c1a...", "score_status": "ok",
               "score": {"value_micro": 510000, "se_micro": 50242, "text": "0.510(50)", "ci_low_micro": 413478, "ci_high_micro": 605782, "n_items": 100,
                         "benchmark_version": "1", "data_sha256": "65ec5cf4...", "hardware": "cpu-cloud",
                         "created_at": "2026-12-22T08:00:00Z", "post_quantum": true},
               "record_url": "/v1/bench/jobs/bj_0f3c.../shards/0/result"}],
  "shards": {"total": 1, "finished": 1},
  "score": {"value_micro": 510000, "se_micro": 50242, "text": "0.510(50)", "n_items": 100, "benchmark": "gsm8k", "benchmark_version": "1",
            "data_sha256": "65ec5cf4...", "method": "item_mean"},
  "refusals": 0,
  "imported": [],
  "records_url": "/v1/bench/jobs/bj_0f3c...",
  "receipt": {"gateway_id": "...", "key_id": "k...", "signature": "...", "public_key": "...", "domain": "NEXUS-BENCH-RECEIPT-v1"}
}
```

## Errors

Every error is the gateway's usual `{"error": {"message", "code"}}` body.

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | Unknown field, bad repo, revision, suite or tier |
| 401 / 403 | `unauthenticated` / `forbidden` | No key, or a key that is not a user or admin key |
| 403 | `gated` | The repo is gated on Hugging Face (any `gated` value but `false`) |
| 403 | `forbidden` | The repo is private or disabled |
| 404 | `not_found` | API off, no public repo/revision, or a job that is not yours (same answer on purpose, CWE-204) |
| 405 | `method_not_allowed` | Other methods on `/v1/bench/hf[/{job}]` |
| 422 | `licence` | The model card names no licence, or one that is unknown or may not be hosted by others (the rule providers apply) |
| 422 | `pickle_only` | Only `.bin/.pt/.pth/.ckpt/.pkl/.pickle` weights (CWE-502) |
| 422 | `unsupported_model` | No `.safetensors`/`.gguf` weights, a weight file without an LFS SHA-256 or with an unusual name, over 10,000 files, or too large for the queue |
| 429 | `rate_limited` | Your key already has the most unfinished benchmark jobs |
| 502 / 504 | `upstream_error` / `upstream_timeout` | Hugging Face could not be reached, redirected, answered too much (> 4 MiB), answered for another repo or commit, or timed out (20 s) |
| 503 | `unavailable` | Too many lookups at once (4), or the queue could not record the job |

## Hugging Face API shape this relies on

Checked live on 2026-12-22 with `GET https://huggingface.co/api/models/{owner}/{name}/revision/{rev}?blobs=true`:
top-level `id`, `sha` (40 hex), `private` (bool), `disabled` (bool), `gated` (`false`, `"auto"` or `"manual"`), and
`siblings[]` with `rfilename`, `size`, `blobId`, and for LFS files `lfs {sha256, size, pointerSize}`. A private or
missing repo answers 401. If Hugging Face changes this shape the API fails closed (502 or 403), never open.

## Changing this format

Changes are reviewed like API changes: a new field is fine within v1 (update this page, the feature page and the
tests in `bench_hf_test.go`); any rename, removal or change of meaning needs `nexus-bench-api-v2` and an owner
decision in the plan (section 8.8).
