# Protocol v0.2 (wire-compatible with v0.1 framing)

All integers big-endian. Reference implementations: C++ (`runtime/include/p2pgpu/framing.hpp`, `control_plane.hpp`) and Python (`tools/interop_test.py`). Canonical example frames: `protocol/examples/frames.txt` (`type session seq payload_hex frame_hex`). A gateway-signed `ExecutionPlan` (`P2PGPU-PLAN-V1`, canonical bytes, signature and `encode_plan` form, signed with a public test-only seed): `protocol/examples/plan-v1.txt`, produced by the Go gateway's tests and checked by `test_runtime`.

## 1. Frame (32-byte header + payload)

`magic u32 0x50325047 | version u16 | type u16 | session_id u64 | sequence u64 | payload_len u32 | crc32 u32` (CRC32/zlib of payload). Decoders accept versions `kMinProtocolVersion..kProtocolVersion` (currently 1..1), reject unknown types, `payload_len > max` before allocation, CRC mismatch, and length mismatch. **Framing errors are fatal: close the connection, no resync.** CRC is not security; authenticity comes from mTLS.

| Type | Name | Type | Name |
|---|---|---|---|
| 1 | Activation | 7 | Register |
| 2 | Cancel | 8 | RegisterAck |
| 3 | Ack | 9 | Heartbeat |
| 4 | Error | 10 | Checkpoint |
| 5 | Hello | 11 | TokenEvent |
| 6 | Challenge | 12 | Metrics |
| 13 | CompressedActivation | | |

Type 13 (added 2026-12-12, PRC-D-03) is an Activation whose body is a `CompressedFrame` (1-byte codec tag 0 none, 1 zstd, 2 lz4, then codec bytes; decompressed size capped at the largest legal activation body). It is optional and per session: a tail that accepts it sends a 9-byte Ack body (8-byte session id, then 0x01); a legacy 8-byte Ack means plain Activation only. The head compresses only if it also opted in, and the tail refuses type 13 unless it announced support. The frame type is inside the Ed25519 transcript, so a plain body cannot be relabelled. A legacy head rejects a 9-byte Ack, so enable the tail option only for heads that know it. Default: off.

(Types 1–4 as in v0.1.)

## 2. Handshake (control channel, session_id 0)

```
Node → Coord: HELLO     min_ver u16 | max_ver u16 | node_id str | pubkey[32] | comp_mask u8 | tier u8 | vram u64 | cpu_threads u32 | nonce[32]
Coord → Node: CHALLENGE selected_ver u16 | compression u8 | server_nonce[32]
Node → Coord: REGISTER  policy(32 B) | signature[64]
Coord → Node: REGISTER_ACK accepted u8 | heartbeat_ms u32 | peer_session u64
```
`str` = u32 length + bytes (node_id `[A-Za-z0-9._-]{1,64}`). Compression mask bits: 1 none, 2 zstd, 4 lz4.

**Version negotiation:** highest version in both ranges; none ⇒ `UnsupportedVersion` and close (no downgrade below either side's minimum).
**Compression negotiation:** common bits; preference zstd > lz4 > none.
**Signature:** Ed25519 over `"p2pgpu/register/v1" | hello.nonce | server_nonce | selected_ver u16 | compression u8 | str node_id | pubkey | policy bytes`. The coordinator verifies against the **pinned** key for `node_id` (the key inside HELLO is not trusted by itself). A fresh server nonce per handshake prevents replay; any policy edit invalidates the signature.

## 3. Resource policy (32 bytes)

`max_vram u64 | max_ram u64 | max_context_tokens u32 | max_concurrent_sessions u32 (1..4096) | max_bandwidth_kbps u32 (0=unlimited) | max_cpu_percent u8 (1..100) | max_gpu_percent u8 (1..100) | allowed_compression u8 (must include none; no unknown bits) | allow_files u8 (0/1)`.

## 4. Compression envelope

`[algo tag u8: 0 none,1 zstd,2 lz4][body]`. zstd frames must declare content size; lz4 body starts with u32 original size. Decoders enforce `max_decompressed_bytes` (default 64 MiB) **before** allocating (bomb defence). Adaptive choice: skip if < `min_compress_bytes`, sampled entropy > 7.5 bits/byte, or link ≥ 10 Gbps; lz4 for fast links/low RTT, zstd otherwise.

## 5. Checkpoint (failed-session recovery)

`"P2KP" | session u64 | layer_begin u32 | layer_end u32 | next_in_seq u64 | next_out_seq u64 | completed_frames u64 | SHA-256(body)[32]`. Recovery: new runner `resume(assignment, checkpoint)` re-loads the stage and restores sequence counters; upstream resends from `next_in_seq`; sequence 0..next_in_seq−1 are rejected as replays. A checkpoint guards against corruption only — store it in a trusted location.

## 6. Errors
Stable `ErrorCode` taxonomy (`result.hpp`); details never contain secrets.

## 7. Error frames in the head/tail stage protocol (type 4)

An Error frame is terminal: the receiver ends the session and closes the connection. The tail sends one of two
forms, depending on whether the head has proven itself:

| When | Body | The head reports |
|---|---|---|
| Before the head's signed Open (Hello) has been verified: bad plan bytes, wrong transport identity, bad head signature | `code u8` (1 byte), unsigned | `InvalidTransition` ("tail rejected session"): the reason is not believed |
| After the head's Open verified: plan replay, expiry, untrusted gateway, model not allowed, wrong layer range, context cap, bad frame in the session | `code u16` sealed like every stage message: `code u16 \| Ed25519 signature[64]`, signed over the domain, direction tail-to-head, type Error, session, the sequence of the head frame it answers (0 for the Open), and the plan hash | the tail's code, for example `PlanReplay` |

The code is the `ErrorCode` enum value in declaration order (`result.hpp`). New codes are only appended, so the
numbers stay stable. The head accepts a signed code only if the signature is from the plan's stage-1 peer for
its own session, sequence and plan, and the code is known. Anything else, including the old 1-byte form, a
forged signature, or an Error signed for another session or sequence, ends the session as `InvalidTransition`.

Why the tail signs nothing before the Open verified: an unauthenticated peer must not be able to collect statements
signed by the tail (no signing oracle). Error frames carry no text, so nothing internal leaks to the peer
(CWE-209).

Compatibility: an older head treats any Error frame as terminal and ignores its body, so it works with a newer
tail. A newer head that gets the old 1-byte form after its Open reports `InvalidTransition`, as before.

## 8. Stage Open: version negotiation (added 2026-12-12, PRC-F-09)

Backward compatible and opt-in on the head. The stage protocol has its own version range, separate from the frame header version (section 1, still 1..1): `1..1000`, this build speaks 1.

| Message | Legacy (unchanged) | Negotiating |
|---|---|---|
| Open (Hello, seq 0), signed body | `encode_plan(plan)` | `encode_plan(plan) \| "P2SV" \| min u16 \| max u16` (8 trailer bytes) |
| Ack (seq 0), signed body | 8 bytes (session) or 9 (session, capability byte 1 = compressed activations accepted) | exactly 11: `session u64 \| capability u8 (0 or 1) \| selected_version u16` |

* A tail takes the plan from the body with the legacy decoder first; only when that fails and the last 8 bytes start with `P2SV` does it strip the trailer and decode the plan. Both forms are canonical and exact-length. A legacy Open therefore gets the legacy Ack, so old heads and new tails interoperate.
* The range is inside the head's signed body: removing or changing it breaks the signature (BadSignature, tested by stripping the trailer in a man-in-the-middle). The tail verifies the signature before it looks at the range, and negotiates before the plan is recorded in the ledger, so a refused version does not burn the plan.
* The tail selects `negotiate_version(local_min, local_max, head_min, head_max)`: the highest version in both ranges, never below either side's minimum (CWE-757). No overlap: a signed `UnsupportedVersion` Error (section 7), which the head reports as `UnsupportedVersion`. A range outside 1..1000 or with min > max is `InvalidArgument`.
* The head checks the selected version lies in its own announced range, else `UnsupportedVersion`; a negotiating head accepts only the 11-byte Ack and a legacy head only the 8 or 9 byte forms.
* Compatibility: a tail built before this section refuses a negotiating Open (it does not accept trailing bytes after the plan, reported as `tail rejected session`); a head must not announce a range to such a tail. Defaults: head off, tail `1:1`. Version 2 adds section 10.

## 9. Caller cancel and token streaming (added 2026-12-12, PRC-E-16, PRC-F-10, PRC-F-11)

* **Cancel on the wire is unchanged:** type 2 Cancel, sealed head-to-tail with the next sequence number and the plan hash. What is new is the trigger: `StageHeadConfig::cancel_requested` is polled before every step (never inside one); when it fires the head sends the sealed Cancel, `generate()` returns the tokens produced so far with `cancelled = true`, and the tail returns from the session (`Ok`), resetting its KV state and freeing the slot. A Cancel with a bad signature is `BadSignature` and ends the session as a failure. If the head vanishes or stalls instead, the tail's receive deadline ends the session and resets the slot (tested). The send of the Cancel is best effort; a lost one falls back to the same deadline.
* **Streaming:** `StageHeadConfig::on_token` is called once per accepted token, in order, at most `max_new` (4096) times. Nothing new is on the head-to-tail wire (tokens already arrive one per TokenEvent, section 7 of the stage protocol). The leg to the caller is the head's stdout: the serve protocol lines `RUNS` / `TOKEN` / `CANCEL` / `CANCELLED` in [../../../docs/commands/p2p-stage-head.md](../../../docs/commands/p2p-stage-head.md), each frame and the total bounded (256 bytes per frame, 1 MiB per request).

## 10. Stage protocol version 2: link probe and half-precision activations (added 2026-12-26)

Both need a negotiated version of 2 or more (section 8). A version 1 peer never sees them.

* **Link probe.** After the Open the upstream side may send Heartbeat frames, sealed like every other frame, with a payload of its choice. The downstream side answers each with a small sealed Heartbeat. At most 64 frames and 256 KiB per session; more is `ResourceExhausted`. The sender times them with its own clock (bandwidth, round trip, jitter).
* **f16 activations.** A CompressedActivation frame whose first payload byte is `0x16` holds IEEE 754 binary16 values, 2 bytes each, for the tensor shape in the frame. The size must match the shape exactly.
* **Chains.** A plan may list 2 to 64 stages. Every middle stage is the tail of the hop before it and the head of the hop after it; the plan and its hash are the same on all hops. A refusal further down comes back as a signed Error (section 7) from the neighbour. See [pipeline-chains.md](../../../docs/features/pipeline-chains.md).

## 11. Schemas and examples

Token events and the resource policy in table form, and the example file that two programs check: [message-schemas.md](message-schemas.md).
