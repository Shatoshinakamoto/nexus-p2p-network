# Model catalog file (`GATEWAY_MODEL_CATALOG_FILE`)

## What it is

This file is the operator's allow-list of the models a gateway may serve. Each model is pinned
to one SHA-256 digest, and the file names the registry hosts models may come from. The gateway
reads it once at start: `LoadModelCatalog` in `P2P-AI-Gateways/Go/internal/gateway/models_catalog.go`,
and the same rules in the decentralized gateway's base library (`decentralized/gateway-core/src/model_catalog.ts`; the
Python and Rust gateways were removed with ADR-031).
How it is used: [features/model-catalog.md](../features/model-catalog.md).

- **Location:** any path the gateway can read, for example `/etc/p2p-ai/models.json`. Mount it
  read-only in Compose. Nothing in the repository ships one: digests must come from models you
  checked yourself.
- **Read by:** the Go, Python, TypeScript and Rust gateways, at start-up. One file serves all four.
  To change it, edit the file and restart the gateway.
- **Absent (variable empty):** the catalog rules are off, and models are routed by name as before.

## Format

The file is JSON (UTF-8), at most 1 MiB, with no comments; this page documents it instead.
Unknown keys are errors. The Python and Rust gateways also refuse a repeated key and a `null` for
`vram_gb` or `auto_provision`; the Go and TypeScript gateways take the last value of a repeated key
and treat `null` as absent. Write each key once and leave out what you do not set, and every
gateway reads the file the same way.

```json
{
  "version": 1,
  "allowed_sources": ["registry.ollama.ai", "hf.co"],
  "models": [
    {"name": "llama3.2:1b", "digest": "sha256:<64 hex from /api/tags>", "vram_gb": 1.6, "auto_provision": true},
    {"name": "hf.co/<org>/<repo>:Q4_K_M", "digest": "sha256:<64 hex>", "umd": {
      "params_b": 14, "kv_heads": 4, "head_dim": 64, "native_ctx": 8192,
      "weights_gb": 9, "quality": 80, "quality_source": "bench-2026-11",
      "decode_tps": 20, "slots": 4
    }}
  ]
}
```

| Key | Type | Required | Allowed values | Meaning |
|---|---|---|---|---|
| `version` | integer | yes | `1` | format version |
| `allowed_sources` | list of host names | no (default `["registry.ollama.ai"]`) | 1-32 DNS names with a dot; no scheme, port or IP | registry hosts models may come from |
| `models` | list | yes | 1-1024 entries | the allow-list |
| `models[].name` | string | yes | Ollama reference `[host/][namespace/]model[:tag]`, lower-case path, tag `[A-Za-z0-9._-]`, no `..` | the name clients use; `:latest` and no tag are the same model; each name once |
| `models[].digest` | string | yes | `sha256:` + 64 lower-case hex, or the 64 hex alone | the model's identity (Ollama manifest digest, as `/api/tags` shows it) |
| `models[].vram_gb` | number | no | 0-4096 | memory the scheduler reserves for it (unless `GATEWAY_MODEL_VRAM_GB` sizes it) |
| `models[].auto_provision` | boolean | no (`false`) | | with `GATEWAY_MODEL_AUTO_PROVISION=true`, the Go gateway may ask an attached node to pull and load it. The other gateways accept the key and show it on the admin route, but have no attached nodes, so it does nothing there |
| `models[].umd` | object | no | see below; every number bounded (params_b ≤ 100000, weights_gb ≤ 10000, quality ≤ 100, decode_tps ≤ 10000000, native_ctx ≤ 16777216, slots ≤ 1000, quality_source ≤ 256 bytes) | optional universal model descriptor (page 02 §6): parameter/KV shape, an operator-declared quality index and decode prior, and suggested slots. `Recommend()` in `models_umd.go` consumes it to rank models; an absent block keeps today's behaviour. A malformed block is a load error (fail closed) |
| `models[].manifest` | list of unit objects | no | see below; max 256 units, declarations ≤ 512 bytes | the runtime licence manifest: one record per loadable unit used at run time besides the base model artefact (adapter, dataset/index shards, merged components, pool members) |

The optional `umd` block is declared, not measured: its numbers are operator priors recorded
in the file (or produced by the node's own benchmark before they reach the catalog). `Recommend()`
uses them to rank candidates; the gateway's measured EWMA replaces a prior after served requests.
A UMD-derived entry may be cited by the licence resolver as the `weight-metadata` evidence class.

| Key | Type | Allowed values | Meaning |
|---|---|---|---|
| `umd.params_b` | number | 0-100000 (billions of parameters) | total parameters; 0/omitted = unknown |
| `umd.active_b` | number | 0-100000, ≤ `params_b` when `params_b` > 0 | active parameters per token (MoE); 0 = dense |
| `umd.kv_heads` | integer | 0-1000000 | `attention.head_count_kv`; 0/omitted = unknown |
| `umd.head_dim` | integer | 0-1000000 | `attention.key_length`; 0/omitted = unknown |
| `umd.native_ctx` | integer | 0-16777216 | maximum native context the model was trained at |
| `umd.weights_gb` | number | 0-10000 | resident weights for the quantised artefact (the value the recommender budgets) |
| `umd.quality` | number | 0-100 | operator/circuit quality index (0-100), scaled to 0-1 for scoring |
| `umd.quality_source` | string | ≤256 bytes, free text | what the quality number came from (e.g. a benchmark round) |
| `umd.decode_tps` | number | 0-10000000 | measured/predicted decode rate on a reference machine |
| `umd.prefill_tps` | number | 0-10000000 | measured/predicted prefill rate (scoring is decode-only today) |
| `umd.slots` | integer | 0-1000 | suggested concurrent seats; the recommendation shrinks it to the machine budget |

An `umd` block is omitted for entries that have no descriptor; `Recommend()` then uses neutral
priors and reports `quality_known`/`speed_known` false. Every key is optional. A block with any
out-of-range or non-finite number is a catalog load error — the gateway refuses the file rather
than ignoring the bad entry.

A `manifest` unit is `{"id": string, "declared": string, "source"?: string, "scope"?: string, "flags"?: string[]}`.
`declared` is the whole SPDX expression kept verbatim; `source` and `scope` must be one of the
allow-listed evidence classes/roles (`source`: `nexus-component`, `weight-metadata`, `umd`, `none`;
`scope`: `model`, `adapter`, `dataset`, `index`, `merged-component`, `pool-member`). A unit with a
failing bound or an unknown `source`/`scope` is a load error — the gateway never drops units at load
time. An empty or missing `manifest` preserves the pre-D31 model-only behaviour. The gateway also
accepts a manifest produced by NEXUS (`license_manifest`) at ingest: `IngestNexusLicenseManifestFromVerifyResponse`
in `internal/gateway/models_catalog_nexus.go` extracts it from a full NEXUS verify response and
ingests it into the same `manifest` field. The NEXUS `aggregate` (summary/flags) is recorded for
audit only — routing evaluates the per-unit conjunction, never the aggregate.

The registry host of a name is its first path segment when that segment contains a dot
(`hf.co/org/repo:q4` comes from `hf.co`). Otherwise the name comes from `registry.ollama.ai`. Every
entry's host must be in `allowed_sources`.

## Entries

The file is site-specific, so the repository has no entries to explain. For each entry you add,
record in your change system why it is there, who asked for it, the date, and where the digest was
checked (machine and command).

## Changing it safely

1. Get the digest from a machine you trust: `curl -s http://127.0.0.1:11434/api/tags`. Never copy
   a digest from a chat message or an unverified web page.
2. Have a second person review the change (the model name, the digest, and any new source host).
   Every new source host widens where nodes may download from.
3. Keep the file owned by root or the deploy user, mode `0644` or `0600`. The gateway refuses a
   file that group or others can write (on Windows, protect it with an ACL).
4. Restart the gateway, then check `GET /v1/admin/models/catalog`.
5. To withdraw a model, remove its entry and restart. Requests for it get 404 at once.

## Risks of misconfiguration

- **A wrong digest** means no node can serve the model: explain shows "differs from the catalog".
  This fails safe.
- **A broad `allowed_sources`**, for example a host where anyone can publish, lets an
  `auto_provision` entry make nodes download from it. The digest still has to match, but keep the
  list short.
- **`auto_provision` on large models** makes nodes download many gigabytes when a user asks for the
  model. Mark only models you want nodes to fetch on demand.
- **A writable file** would let anyone with that access change what the network serves. The
  gateway refuses group/other-writable files, but the owner account must also be protected.
- **A `manifest` with a restrictive or unknown unit** routes no more than the most-restrictive
  unit would: every unit must clear the request's licence requirement or the model is refused
  (D31 conjunction). A `manifest` that does not match the NEXUS composite is a load error, never
  a partial permissive view. The ingest seam (`models_catalog_nexus.go`) is the trusted path for
  populating `manifest` from a NEXUS verify response; hand-written `manifest` entries must use the
  allow-listed `source`/`scope` vocabulary or they fail load.

- **An `umd` block with an out-of-range or non-finite number** fails catalog load (fail closed),
  the same as any other malformed entry. UMD numbers are operator-declared priors, not
  measurements, so a wrong value does not break routing — it only skews a recommendation.
  `Recommend()` treats missing/unknown speed or quality with neutral priors and labels them
  (`quality_known`/`speed_known` false), so an imperfect UMD never makes an unmeasured model the
  only visible pick.
