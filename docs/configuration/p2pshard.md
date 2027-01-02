# p2pshard configuration file

## Location, format, loading
- **What reads it:** `p2pshard serve` and `p2pshard check` (`P2P-AI-Nodes/Go/internal/shard/config.go`), from `--config PATH`.
- **Format:** JSON, at most 64 KiB. Parsing is strict: unknown keys and trailing data are refused, and every field is validated before anything starts (fail closed, NIST CM-6, CWE-20). JSON has no comments, so this page documents every key.
- **Reload:** restart p2pshard.
- **Permissions:** the file holds paths only, no secrets. Keep it writable only by the operator, because it names the binary p2pshard runs (CWE-732).
- **Secrets:** `enroll_token_file` and `signing_key_file` point to files with one value each. They must be readable only by p2pshard's account: on POSIX mode 0600, on Windows a DACL with only this account, SYSTEM and Administrators. Fill them from your secrets manager. Never put the values in this file.

## Top-level keys
| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `name` | string | none | `[A-Za-z0-9._-]{1,64}` | yes | Registration name. Must equal the pipeline's `head_node` in the gateway's pipelines file |
| `listen` | string | `127.0.0.1:11500` | `HOST:PORT` | no | Where the gateway's requests arrive. Bind only the interface the gateway reaches (NIST SC-7) |
| `endpoint` | string | none | `http(s)://host[:port]`, no user info, path or query | yes | The URL the gateway calls (sent at registration). Use https across machines |
| `tls_cert`, `tls_key` | path | empty | PEM files, set together | no | Serve HTTPS on `listen` (TLS 1.2 minimum). **Recommended** whenever the gateway is on another machine (NIST SC-8) |
| `gateway_url` | string | none | `http(s)://host[:port]` | yes | The gateway's node API: registration and heartbeats. Plain `http` only on loopback or a private test network (**INSECURE — DEV ONLY** elsewhere) |
| `gateway_ca` | path | empty (system roots) | PEM bundle | no | Pins the CA of a gateway with a private certificate (CWE-295) |
| `enroll_token_file` | path | none | secret file | yes | Holds the gateway's `GATEWAY_ENROLL_TOKEN` |
| `signing_key_file` | path | none | secret file, ≥ 32 characters | yes | Holds the gateway's `GATEWAY_SIGNING_KEY`, which verifies every request (HMAC-SHA256) |
| `model.name` | string | none | `[A-Za-z0-9._:/@+-]{1,256}` | yes | The model name, equal to the pipeline's `model.name` |
| `model.path` | path | none | GGUF file | yes | The model file. The head hashes it each time it loads its layers (once in resident mode, every run in `per_request` mode) |
| `model.sha256` | string | none | 64 hex | yes | The pinned digest, equal to the pipeline's `model.digest` (CWE-494) |
| `max_new_tokens` | integer | 512 | 1-4096 | no | Upper bound per answer. A request's `options.num_predict` can only lower it (CWE-770) |
| `run_timeout_s` | integer | 900 | 10-3600 | no | Hard limit for one request. When it passes, the head is killed; in resident mode the next request starts a new one (NIST SC-5) |
| `queue_wait_s` | integer | 30 | 0-300 | no | Added 2026-12-26. The head serves one request at a time; another one waits this long for it before it gets 429. At most 8 wait (CWE-770). 0 = refuse at once, as before |
| `vram_gb`, `ram_gb` | number | 0 | 0-4096, 0-65536 | no | Reported to the gateway at registration |

## `head` keys (flags passed to `p2p_stage_head`, see [p2p-stage-head.md](../commands/p2p-stage-head.md))
| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `binary` | path | `p2p_stage_head` (PATH lookup); `nexus-runtime` when `engine` is `nexus` | executable | no | Prefer an absolute path to a binary only the operator can write (CWE-426) |
| `connect` | string | none | `IPV4:PORT` | yes, unless `next` is set | The address of stage 1 |
| `next` | object | empty | peer id to `IPV4:PORT`, at most 64 | no, `cpp` engine only | Added 2026-12-26. Address book for stage 1 (`p2p_stage_head --next`). Needed when the pipeline has `check_stages` with another stage 1. A plan that names a peer outside the list is refused (CWE-918) |
| `activation_codec` | string | `none` | `none`, `lz4`, `zstd`, `adaptive`, `f16` | no, `cpp` engine only | Added 2026-12-26. How activations are sent to stage 1. `f16` makes p2pshard announce protocol versions 1 to 2 |
| `ca`, `cert`, `key` | path | none | PEM files | yes | mTLS cluster CA, this head's certificate (URI SAN `spiffe://<domain>/peer/<peer_id>`) and key (0600) |
| `crl` | path | empty | PEM CRL | no | Turns on revocation checks (CWE-299) |
| `trust_domain` | string | empty (any under `ca`) | `[a-z0-9._-]{1,255}` | no | Pins the tail's SPIFFE trust domain |
| `peer_id` | string | none | `[A-Za-z0-9._-]{1,128}` | yes | This head's id, stage 0's `peer_id` in the pipeline |
| `identity_seed` | path | none | secret, 64 hex | yes | The head's Ed25519 seed. Owner-only on POSIX and on Windows |
| `trust` | path | none | trust file | yes | Holds the gateway's `trust_line` and the tail's public key. Must not be writable by others |
| `trusted_gateways` | array | none | 1-16 ids, `[A-Za-z0-9._:-]{1,128}` | yes | `GATEWAY_ID`s whose plans this head accepts |
| `backend` | string | `cpu` | `cpu`, `vulkan`, `rocm`, `hip`, `cuda`, `metal` | no | Compute backend |
| `gpu_device` | integer | 0 | 0-63 | no | Local GPU index for the backend |
| `n_ctx` | integer | 4096 | 16-32768 | no | Context size |
| `threads` | integer | 0 (automatic) | 0-1024 | no | CPU threads |
| `recv_timeout_ms` | integer | 120000 | 100-600000 | no | Deadline for each tail answer |
| `mode` | string | `resident` | `resident`, `per_request` | no | Added 2026-11-23. `resident`: one `p2p_stage_head --mode serve` stays running with its layers loaded, and each request goes to it over a private pipe. `per_request`: a new head for every request, which reloads the layers each time (the old behaviour). Both verify every plan the same way. A resident head that fails, hangs past `run_timeout_s` or answers out of protocol is stopped, and the next request starts a fresh one (fail closed). Resident mode keeps the head's GPU memory in use while p2pshard runs |
| `layers` | string | empty | `BEGIN:END`, `0 <= BEGIN < END <= 100000`, `resident` only | no | Added 2026-11-23. The head's layer range (stage 0 of the pipeline, for example `0:46`). When set, p2pshard loads the layers before it registers, so the gateway only sends requests to a head that can answer at once. Empty: the layers load with the first request. A plan with another range is refused (`NotAssigned`) |
| `engine` | string | `cpp` | `cpp`, `nexus` | no | Added 2026-12-07 (ADR-038 E5). `cpp` runs `p2p_stage_head`; `nexus` runs NEXUS Engine's `nexus-runtime stage head` with the same flags (default `binary` then `nexus-runtime`). Sent to the gateway as `stage_engines` at registration. `nexus` needs `backend` `cpu` (the NEXUS stage is CPU-only for now). `p2pshard serve --engine` overrides it |
| `load_timeout_s` | integer | 900 | 10-3600 | no | Added 2026-11-23. Limit for starting the resident head and loading `layers`. When it passes, p2pshard exits 1 instead of registering |

## Complete example (placeholders)
```json
{
  "name": "shard-head-1",
  "listen": "0.0.0.0:11500",
  "endpoint": "https://head.example.lan:11500",
  "tls_cert": "/etc/p2pshard/https.pem",
  "tls_key": "/etc/p2pshard/https.key",
  "gateway_url": "https://gateway.example.lan:8080",
  "gateway_ca": "/etc/p2pshard/gateway-ca.pem",
  "enroll_token_file": "/etc/p2pshard/secrets/enroll.token",
  "signing_key_file": "/etc/p2pshard/secrets/signing.key",
  "model": {"name": "qwen2.5:32b-split", "path": "/models/qwen2.5-32b-q4_k_m.gguf",
            "sha256": "<64 hex>"},
  "head": {
    "binary": "/opt/p2p/bin/p2p_stage_head",
    "connect": "192.0.2.20:7400",
    "ca": "/etc/p2p/ca.pem", "cert": "/etc/p2p/pc-head.pem", "key": "/etc/p2p/pc-head.key",
    "trust_domain": "p2p-ai.example",
    "peer_id": "pc-head",
    "identity_seed": "/etc/p2p/pc-head.seed",
    "trust": "/etc/p2p/trust.txt",
    "trusted_gateways": ["gw-main"],
    "backend": "vulkan", "gpu_device": 0, "n_ctx": 4096,
    "mode": "resident", "layers": "0:46", "load_timeout_s": 900
  },
  "max_new_tokens": 512,
  "run_timeout_s": 900,
  "vram_gb": 20
}
```
See [features/split-sessions.md](../features/split-sessions.md) for the whole setup.
