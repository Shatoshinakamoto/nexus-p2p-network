# NEXUS answer receipts, token savings and the chat memory store (ADR-061 NI1, C1 B, C3 B)

Status: built 2026-12-07 (Go node and Go gateway). The chat app part (turn inspector, savings view, Add to the answer,
Memory view; NI2) lives in the private master repository. Design: [chat-nexus-inspector-design.md](chat-nexus-inspector-design.md).

## 1. Overview

When a NEXUS Engine node answers, the NEXUS proxy (or native runtime) says how it packed the prompt, how many tokens it
saved and which mode ran. Until now the gateway only counted the token numbers in metrics. Now:

* **Receipts:** the job's own key sees, per answer, the token ledger and a small receipt (execution and runtime
  mode, quality tier, prefix hash, elapsed time, images de-duplicated) on `GET /v1/jobs/{id}` and in the stream's
  `: p2p` comment.
* **Savings:** `GET /v1/usage` adds `nexus_tokens_saved` and `nexus_tokens_original` for this month.
* **Admin receipts list** (operator option, `GATEWAY_NEXUS_RECEIPTS_ADMIN=on`): `GET /v1/admin/nexus/receipts`.
* **Chat memory store** (operator option, `GATEWAY_CHAT_MEMORY=on`): `GET|PUT|DELETE /v1/memory` keeps a key's
  chat-app memories sealed on the gateway, so they follow the person to other browsers. Without it, memories stay in
  the browser's encrypted vault (the default, C3 A).

## 2. How it works

```mermaid
sequenceDiagram
    participant NX as NEXUS proxy / runtime
    participant N as Go node
    participant G as Go gateway
    participant A as Chat app (job's key)
    NX-->>N: answer + x-nexus-* headers
    N->>N: nexus_receipt.go: allow-list, patterns, ranges
    N->>G: completed {nexus_tokens, nexus_receipt}
    G->>G: node_attach.go chatChunk: check again, nexus_receipts.go noteNexus (NEXUS nodes only)
    G-->>A: answer (no receipt in the body)
    A->>G: GET /v1/jobs/{id} (owner check)
    G-->>A: {..., nexus: {original, packed, saved, receipt}}
```

* Node (`P2P-AI-Nodes/Go/internal/node/nexus_receipt.go`): reads six headers; words must match
  `^[a-z][a-z0-9_-]{0,23}$`, the prefix hash 64 lower-case hex, numbers whole and in range (elapsed up to one day,
  images up to 100000). Invalid fields are dropped. The field is deleted from every backend chunk first, so only the
  headers fill it. `executor.go` checks it again before the completed event (NODE-SPEC 3.3).
* Gateway (`nexus_receipts.go`): `chatChunk` copies a valid receipt into the final chunk; `noteNexus` stores ledger and
  receipt on the job when the node's engine is `nexus-proxy` or the model is a native `nexus/` model, and adds the
  saved tokens to the key's monthly tally (memory only). `job.pub()` and the stream status comment add `nexus`.
* Admin list: the newest 500 jobs the gateway keeps; for those with a receipt: job id, model, tier, engine, start
  time and the receipt, plus totals.
* Memory store (`chat_memory.go`): one file per key, `<workspace dir>/chat-memory/<sha256 of the key id>.json`,
  holding `{version: 1, sealed}` where `sealed` is base64(nonce || AES-256-GCM ciphertext) of the JSON entry list,
  with the key id as associated data. `PUT` replaces the whole list (the app keeps the list and syncs it).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node or backend forging receipts | Allow-listed headers only; closed patterns and ranges on the node and again on the gateway; the field is removed from backend chunks; only `nexus-proxy` nodes or native models fill the job's `nexus` | CWE-20, CWE-345 |
| Receipts identifying nodes | No node id, address, cluster member or session id; the prefix hash is over the packed prefix only | CWE-200 |
| Another key reading receipts | Job records are owner-only (existing check, 404 for others); the usage tally is per key | CWE-639, OWASP API1 |
| Admin list exposing people's data | Off by default; allow-listed fields; no prompt, answer or owner key | CWE-359, NIST AC-6 |
| Memories readable at rest or by another key | AES-256-GCM with a key file of its own, fresh CSPRNG nonce per write, key id as associated data (a copied file does not open), owner-only files written atomically | NIST SC-28, SC-13, CWE-311, CWE-639 |
| Path tricks with key ids | The file name is a SHA-256 of the key id; no input reaches the path | CWE-22 |
| Oversized or hostile memory input | Unknown fields refused; id pattern, unique ids, text 1-1024 bytes of UTF-8 without control characters, at most 200 entries, body at most 256 KiB | CWE-20, CWE-400 |
| A wrong or lost key file | Start-up fails when the key file cannot be read; a file that does not open is reported (500 `memory_unreadable`), never served or silently replaced | CWE-636 |
| Memory text in logs | Audit lines name the key and the count only | NIST AU-2, CWE-532 |

Formal compliance needs an assessment.

## 4. How to use it

Receipts and savings need no setting: they appear when NEXUS nodes answer.

```bash
# Read a job's receipt (the X-P2P-Job-Id header of the answer):
curl -s -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/jobs/$JOB_ID
# -> {"id":"...","engine":"nexus-proxy","nexus":{"original":900,"packed":300,"saved":600,
#     "receipt":{"execution_mode":"live","prefix_hash":"ab12..."}}, ...}
```

Operator options (see [gateway-compose.md](../configuration/gateway-compose.md)):

```bash
GATEWAY_NEXUS_RECEIPTS_ADMIN=on                 # admin list at /v1/admin/nexus/receipts
GATEWAY_CHAT_MEMORY=on                          # sealed per-key memories at /v1/memory
GATEWAY_CHAT_MEMORY_KEY_FILE=/run/secrets/p2p-chat-memory.key   # 32 raw bytes or 64 hex; its own key
# Make a key:  head -c 32 /dev/urandom > p2p-chat-memory.key && chmod 600 p2p-chat-memory.key
```

```bash
curl -s -X PUT -H "Authorization: Bearer $P2P_API_KEY" -H "Content-Type: application/json" \
  -d '{"entries":[{"id":"m1","text":"I prefer metric units"}]}' https://gateway.example/v1/memory
```

## 5. Dependencies

Go standard library only (`crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/sha256`, `regexp`). No new modules;
`govulncheck` runs with the gateway packages.

## 6. Limitations and known risks

* Receipts are what the node's NEXUS process reported; a volunteer can still lie within the allowed ranges. They are
  shown as reported, not as proof.
* The monthly savings tally is kept in memory per replica and starts again after a restart.
* The memory store is per replica: it refuses to start with `GATEWAY_REDIS_URL`.
* Losing `GATEWAY_CHAT_MEMORY_KEY_FILE` loses the stored memories (by design); back it up apart from the data.
* `x-nexus-elapsed-ms` is not sent by the current NEXUS proxy; the field appears when a NEXUS version sends it.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| No `nexus` on a job | The answer came from an Ollama node, or the NEXUS proxy sent no receipt headers |
| `memory_off` (404) | The operator has not set `GATEWAY_CHAT_MEMORY` |
| Start-up error `chat memory: GATEWAY_CHAT_MEMORY_KEY_FILE` | The key file is missing or not 32 bytes / 64 hex |
| `memory_unreadable` (500) | The file does not open with the current key file (key changed or file copied); restore the right key file |
| `receipts_admin_off` (404) | The operator has not set `GATEWAY_NEXUS_RECEIPTS_ADMIN` |

## 8. Test evidence

- [2026-12-07_122257Z_gateway_59cb2b7](../../HistoryTest/runs/2026-12-07_122257Z_gateway_59cb2b7/RUN.md): go vet, 8/8 Go gateway packages pass (receipt and memory tests), API docs 0 missing.
- [2026-12-07_122535Z_node_59cb2b7](../../HistoryTest/runs/2026-12-07_122535Z_node_59cb2b7/RUN.md): go vet, 16/16 Go node packages pass (receipt header and forgery tests).
- [2026-12-07_122819Z_gateway_c96b101](../../HistoryTest/runs/2026-12-07_122819Z_gateway_c96b101/RUN.md): after merging main (PR 707): go vet, 8/8 Go gateway packages pass.
