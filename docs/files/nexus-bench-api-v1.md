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
| `repo` | string or null | The repo id as asked. Null after a gateway restart until the same POST is made again (the mapping is kept in memory) |
| `revision` | string or null | The pinned 40-hex commit (same null rule) |
| `files` | array or null | The pinned weight files `{path, sha256, size}`, sorted by path; `.safetensors` and `.gguf` only, never pickle (same null rule) |
| `model_cid` | string | CIDv1 (raw codec, sha2-256, base32 `bafkrei...`) of the canonical manifest below: the model's identity in the queue |
| `job` | string | Queue job id `bj_<32 hex>`; idempotent per API key, repo, commit, suite and tier |
| `suite`, `tier` | string | As asked (tier defaulted) |
| `status` | string | Queue state: `queued`, `running`, `verifying`, `submitted` (no verification on this gateway), `done`, `needs_attention`, `cancelled` |
| `queue` | object | `{position, eta_s}`: shards ahead of this job and an ETA in seconds; each is null when not known (finished job, or fewer than 3 measured shards for the ETA) |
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
| `signer_key` | string | Optional: the provider's advertised Ed25519 node key (hex) when its lease was bound to a signed advert |

Scores (type scores, universal score) are computed from the records by `nexus-bench score`; they are not in this
version of the answer (engine rows NBS-20/21 add them).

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
an object. Read by `p2pbench` (`P2P-AI-Nodes/Go/internal/benchprov/hf.go`); written by the gateway half (separate change).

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
               "verified": "unverified", "record_url": "/v1/bench/jobs/bj_0f3c.../shards/0/result"}],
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
