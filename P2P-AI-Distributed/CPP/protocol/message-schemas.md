# Message schemas: token events and resource policy

Purpose: the exact bytes and lines of the messages that carry generated tokens and a node's limits, with checked examples.
The rest of the protocol is in [protocol-v0.2.md](protocol-v0.2.md). All integers are big-endian.

## 1. TokenEvent (stage protocol, message type 11, tail to head)

Sent once per step. Every middle stage checks it and passes it on.

| Field | Type | Meaning |
|---|---|---|
| `position` | u32 | Position of the new token: `n_past + n_tokens` of the step it answers. The receiver refuses any other value |
| `token` | i32 | Token id, 0 or more; below the vocabulary size where the receiver knows it |

The body is exactly 8 bytes. It travels inside a sealed frame: the 32-byte header, the body and a 64-byte Ed25519
signature over the session, the sequence number, the plan hash and the body. Example `stage_token_event`: position 129,
token 9,707.

## 2. Token events on the way to the caller

| Hop | Form | Where it is described |
|---|---|---|
| Head to p2pshard (pipe) | `P2PHEAD1 TOKEN <text_bytes>`, then 1 to 256 bytes of text; ends with `OK`, `CANCELLED` or `ERR` | [p2p-stage-head.md](../../../docs/commands/p2p-stage-head.md#serve-protocol---mode-serve) |
| p2pshard or node to gateway | One JSON object per line, Ollama's chat form; attached nodes send signed job events | [NODE-SPEC.md](../../../P2P-AI-Nodes/spec/NODE-SPEC.md) |
| Gateway to caller | Server-sent events or JSON lines, as the chosen API defines | [gateway-api-dialects.md](../../../docs/features/gateway-api-dialects.md) |

Text is untrusted model output. Every hop limits its size, and the head removes control characters (CWE-150, CWE-770).

## 3. Resource policy (control channel, 32 bytes)

Sent by a node in REGISTER and covered by its signature. The field order is in
[protocol-v0.2.md section 3](protocol-v0.2.md#3-resource-policy-32-bytes).

| Field | Type | Allowed |
|---|---|---|
| `max_vram`, `max_ram` | u64 | bytes |
| `max_context_tokens` | u32 | |
| `max_concurrent_sessions` | u32 | 1 to 4096 |
| `max_bandwidth_kbps` | u32 | 0 = no limit |
| `max_cpu_percent`, `max_gpu_percent` | u8 | 1 to 100 |
| `allowed_compression` | u8 | bit set; must contain "none"; unknown bits are refused |
| `allow_files` | u8 | 0 or 1 |

## 4. Checked examples

[examples/control-v1.txt](examples/control-v1.txt) holds one example of HELLO, CHALLENGE, the policy, REGISTER, its
transcript, REGISTER_ACK, a checkpoint and a TokenEvent as `name=hex`. The keys in it are public test values.

Two independent programs check it in every test run: `test_runtime` (`test_control_vector`) encodes, decodes and verifies
with the runtime's code, and also flips every bit of the signed message; `tools/control_vectors.py` builds the same bytes
from the protocol text alone. If you change a message on purpose, change the protocol text, both programs and the file.
