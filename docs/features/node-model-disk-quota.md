# Node model disk quota (`max_model_disk_gb`)

## 1. Overview
With `allow_pull` a signed `load_model` for a model that is not installed makes the provider's Ollama download it.
Without a bound, a gateway (or anyone holding its signing key) could fill the provider's disk. The config key
`max_model_disk_gb` (0 to 1048576, default 0) sets how much disk the installed models may use. It is in all five nodes
(Python, Go, Rust, TypeScript, C++) and specified in NODE-SPEC section 4.1 with 28 shared vectors (`pull_quota`).

## 2. How it works
```mermaid
sequenceDiagram
  participant G as Gateway
  participant N as Node
  participant O as Ollama
  G->>N: signed load_model (not installed)
  N->>N: policy, allow_pull, quota_bytes > 0, used < quota
  N->>O: POST /api/pull stream=true
  O-->>N: NDJSON progress (layers: digest + total)
  N->>N: used + sum(layers) > quota ? close stream (cancels download)
  O-->>N: success
  N->>O: GET /api/tags
  N->>N: used_after > quota ? DELETE /api/delete
  N->>N: digest check (ADR-005), load
```
Results: no quota is `permission_denied` / `disk_quota_unset`; over quota is `resource_exhausted` /
`disk_quota_exceeded`; any other pull problem is `internal` / `pull failed`. A pull has no whole-request timeout. It
fails after 30 minutes without any data (Ollama is silent while it checksums a large download; a real 40 GB model went
quiet for over 5 minutes, which an earlier 5 minute limit cut off).

## 3. How it is secure
- Deny by default: no quota refuses every pull and Ollama is not asked (CWE-770). A warning is logged at start when `allow_pull` is on without a quota.
- The download is stopped as soon as announced layer sizes would cross the quota, then size is re-checked from `/api/tags`, and an over-quota result is deleted (CWE-400).
- Strict types: a layer needs a string digest and a numeric, non-boolean `total >= 0`; totals are floored and capped at 2^51; at most 64 layers; the installed-size sum saturates (CWE-1284, CWE-190, CWE-1287).
- Config values outside 0..1048576, booleans and strings are config errors.
- Limits: the quota counts every installed model at full size (shared layers count more than once, the safe direction); models installed by hand are counted but never deleted. Not a compliance claim.

## 4. How to use it
Set `"allow_pull": true, "max_model_disk_gb": 100` in the node config (see `P2P-AI-Nodes/spec/node.example.json`). The
quota is for all installed models, not only pulled ones. Gateway auto-provisioning
([model-catalog.md](model-catalog.md)) needs both keys.

## 5. Dependencies
None added.

## 6. Limitations
Resumable downloads rely on Ollama (a cancelled pull keeps its partial file, which is not counted). The 30 minute idle
limit is fixed.

## 7. Troubleshooting
- `disk_quota_unset`: set `max_model_disk_gb`.
- `disk_quota_exceeded`: raise it or remove models in Ollama.
- `pull failed` after a long quiet phase: check Ollama's log; the node waits 30 minutes for data.

## Pull on assignment (`pull_on_assign`, PRC-G-02, 2026-12-12)

Opt-in (default false; needs `allow_pull` and a `max_model_disk_gb` quota; config load fails without `allow_pull`).
A signed `run_inference` that carries `model_name` and `model_digest` for a model the node does not hold makes the node
pull it itself on the model worker (`internal/node/assign_pull.go`): the model must be in `allowed_models` (or the
built-in catalog), the same LOAD_MODEL policy check runs, the pull uses the disk quota above, and the digest after the
pull must equal the assigned one. On a mismatch the pulled model is deleted and the job fails with `invalid_argument` /
`digest mismatch`. Tests with a fake Ollama: `internal/node/assign_pull_test.go` ([run](../../HistoryTest/runs/2026-12-12_140358Z_node-go_9654735)).
The Go gateway does not yet send `model_name` in `run_inference` (it routes only to nodes that report the model loaded),
so today this serves other signed senders and the load_model path stays the gateway's own route.
