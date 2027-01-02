# `p2p_stage_worker`

## Purpose
Serves the **tail stage** of a layer-sharded model, or since 2026-12-26 a **middle stage** of a chain ([pipeline-chains.md](../features/pipeline-chains.md)), over mutually authenticated TLS 1.3. It loads only its own layer range of a pinned GGUF file once, listens with `MtlsListener`, and serves head node sessions until it is stopped: one at a time by default, or up to `--sessions` (1-16) at the same time, each on its own KV cache next to the one loaded copy of the weights (added 2026-11-23, rank 10). Each session must carry an `ExecutionPlan` signed by a trusted gateway (the Go gateway signs them with `POST /v1/admin/plans`, see [features/gateway-plan-signing.md](../features/gateway-plan-signing.md)). The head side is [`p2p_stage_head`](p2p-stage-head.md). The protocol is described in [`P2P-AI-Distributed/CPP/docs/features/sharded-inference.md`](../../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md), and the transport in [`mtls-transport.md`](../../P2P-AI-Distributed/CPP/docs/features/mtls-transport.md).

Source: `P2P-AI-Distributed/CPP/runtime/src/stage_worker_main.cpp` (binary), `runtime/src/stage_worker.cpp` and `runtime/include/p2pgpu/stage_worker.hpp` (library code, unit-tested by `test_mtls` cases 15-20 and 32).

## Synopsis
```
p2p_stage_worker --print-public-key SEED.hex
p2p_stage_worker --listen IPV4:PORT --ca CA.pem --cert NODE.pem --key NODE.key [--crl CRL.pem]
                 [--trust-domain DOMAIN]
                 --peer-id ID --identity-seed SEED.hex --trust TRUST.txt --trusted-gateway ID...
                 --model MODEL.gguf --model-sha256 HEX --layers BEGIN:END --ledger PATH
                 [--allow-digest HEX] [--n-ctx N] [--threads N] [--backend NAME] [--gpu-device N] [--sessions N] [--max-sessions N]
                 [--recv-timeout-ms N] [--send-timeout-ms N] [--accept-timeout-ms N] [--protocol-range MIN:MAX]
                 [--next PEER_ID=IPV4:PORT ...] [--next-codec NAME] [--connect-timeout-ms N] [--accept-compressed on|off]
                 [--queue N] [--queue-timeout-ms N] [--sessions-per-peer N]
p2p_stage_worker --help
```

## Build
The binary is built when OpenSSL is found (`P2PGPU_ENABLE_MTLS=ON`, the default), on POSIX and, since 2026-11-23, natively on Windows (MinGW-w64/MSYS2 with `mingw-w64-x86_64-openssl`). On Windows the permission rules for the seed and trust files are checked on the file's DACL ([stage-worker-files.md](../files/stage-worker-files.md#windows)), and the listener uses `SO_EXCLUSIVEADDRUSE` so no other process can bind the same port. Real compute needs `-DP2PGPU_WITH_LLAMA=ON`. Without it the binary still builds, and exits 1 with `built without llama.cpp/ggml` when it tries to load the model.
```
cmake -S P2P-AI-Distributed/CPP -B build -DP2PGPU_WITH_LLAMA=ON
cmake --build build --target p2p_stage_worker
```
For a GPU stage add the backend's flag, for example `-DP2PGPU_LLAMA_VULKAN=ON` (needs the Vulkan headers, loader and `glslc`), `-DP2PGPU_LLAMA_HIP=ON` or `-DP2PGPU_LLAMA_CUDA=ON` (see `P2P-AI-Distributed/CPP/BUILD.md`).

## Privileges
Run it as a dedicated **unprivileged** user (for example `p2p-worker`). It needs:
* read access to the TLS files, the identity seed (which must be mode 0600 or stricter and owned by that user), the trust file and the model;
* read and write access to the directory that holds the ledger;
* a TCP port. Use a port above 1023 so no capability is needed. Never run it as root or give it `CAP_NET_BIND_SERVICE` just to use a low port.

## Options
Every flag takes exactly one value (`--flag value`). Flags marked "repeatable" can be given more than once. Unknown flags, a flag without a value, and a stray argument that does not start with `--` are usage errors (exit 2). There are no insecure defaults: every security control is mandatory.

| Flag | Type | Default | Allowed values | Required | Description and security impact |
|---|---|---|---|---|---|
| `--listen` | `IPV4:PORT` | none | IPv4 literal, port 1-65535 | yes | Address to bind. `127.0.0.1` accepts local heads only. `0.0.0.0` accepts every interface; firewall the port to the head nodes' addresses (NIST SC-7). Hostnames and IPv6 are not supported yet. |
| `--ca` | path | none | PEM file | yes | Cluster CA that issues node certificates. This is the trust anchor for client certificates: only heads with a certificate from this CA can connect (CWE-295). |
| `--cert` | path | none | PEM file, chain allowed | yes | This node's certificate. Its one URI SAN must be `spiffe://<trust-domain>/peer/<--peer-id>`, because heads check the tail's SPIFFE peer id against the plan. The CN is ignored. Requirements: [mtls-transport.md](../../P2P-AI-Distributed/CPP/docs/features/mtls-transport.md) section 4. |
| `--key` | path | none | PEM private key | yes | Private key for `--cert`. Secret: keep it 0600 and supply it from your secrets store. |
| `--trust-domain` | string | empty (any) | `[a-z0-9._-]{1,255}` | no | SPIFFE trust domain a head's certificate must be in. Empty accepts any trust domain under `--ca`, which is enough when that CA serves one network only. Set it when the CA issues certificates for more than one network or workload family (CWE-295). |
| `--crl` | path | empty (off) | PEM CRL | no | Turns certificate revocation checking on (`X509_V_FLAG_CRL_CHECK`). Strongly recommended in production (CWE-299). The CRL is read once at start, so restart the worker to pick up a new one. |
| `--peer-id` | string | none | `[A-Za-z0-9._-]{1,128}` (no `:`, because a SPIFFE ID cannot carry it) | yes | This node's id in plans and in its certificate's SPIFFE ID. The worker only serves plans that assign it stage 1. |
| `--identity-seed` | path | none | file with 64 hex characters and an optional newline | yes | This node's Ed25519 signing key seed. Secret. Refused if it is not a regular file, is larger than 256 bytes, or is accessible by group or others (CWE-732). A symlink is followed (Kubernetes mounts secrets that way) and the checks apply to the file it points to. The seed is wiped from memory after the key is derived. Format: [stage-worker-files.md](../files/stage-worker-files.md#identity-seed). |
| `--trust` | path | none | trust file, at most 1 MiB, not writable by group or others | yes | Pinned Ed25519 public keys for gateways and head nodes. Anyone who can edit it can authorize their own gateway, so it is refused when group or others can write it (CWE-732). Format: [stage-worker-files.md](../files/stage-worker-files.md#trust-file). |
| `--trusted-gateway` | string, repeatable | none | `[A-Za-z0-9._:-]{1,128}`; must have a key in `--trust` | yes (at least one) | Gateways whose signed plans this worker accepts (deny by default, NIST AC-3). A gateway without a key in the trust file is a configuration error (exit 2). |
| `--allow-digest` | hex, repeatable | the `--model-sha256` value | 64 hex characters, equal to `--model-sha256` | no | Model digests this worker accepts in plans. A worker serves only the model it loaded, so the allow-list is always exactly the pinned digest; any other value is a usage error (exit 2). Plans for other models are refused (`ModelNotAllowed`). Kept so configs can state the allow-list explicitly. |
| `--ledger` | path | none | writable file path | yes | Persistent record of consumed plans, so a restart cannot re-accept a spent plan (CWE-294). Created owner-only if missing. Format: [stage-worker-files.md](../files/stage-worker-files.md#plan-ledger). |
| `--model` | path | none | GGUF file | yes | Model file. Only the tensors for `--layers` (plus the output head) are loaded. |
| `--model-sha256` | hex | none | 64 hex characters, case-insensitive | yes | SHA-256 of the model file. The file is hashed at start and the load fails if it differs, so a swapped file is never served (CWE-494). It is also the only model digest plans may name. Hashing takes a few seconds per GB at start. Get it with `sha256sum MODEL.gguf`. |
| `--layers` | `BEGIN:END` | none | `1 <= BEGIN < END <= 4096` | yes | Half-open layer range `[BEGIN, END)`. `END` must equal the model's layer count, because this is the tail stage (otherwise exit 2). |
| `--n-ctx` | integer | 512 | 16-32768 | no | Context length for the KV cache. Bounds memory per session (CWE-770). |
| `--max-model-bytes` | integer | 8589934592 (8 GiB) | 1048576-4398046511104 | no | Largest GGUF file this stage loads (added 2026-11-23). Raise it for a big model, for example to the file's exact size; p2pshard and `p2psplit` do that for files over 8 GiB. Bounds what an unexpected file can make the stage map (CWE-770). |
| `--threads` | integer | 0 | 0-1024 | no | Compute threads. 0 uses every hardware thread. |
| `--backend` | name | `cpu` | `cpu`, `vulkan`, `rocm` (or `hip`), `cuda`, `metal` | no | Compute device kind for this stage. A GPU kind puts the stage's weights and KV cache in that GPU's memory. The kind must be compiled in (`-DP2PGPU_LLAMA_VULKAN=ON` and so on) and a device of that kind must be present, otherwise the binary exits 1 (`DeviceInvalid`). It never falls back to the CPU or to another GPU kind, so a node cannot report GPU capacity it is not using. `auto` and lists are refused (exit 2). |
| `--gpu-device` | integer | 0 | 0-63 | no | Which device of `--backend` to use, counted from 0 in the driver's order (`Vulkan0`, `Vulkan1`, ...). Ignored for `cpu`. A number past the last device is refused (`DeviceInvalid`). The startup line names the device that was picked. |
| `--sessions` | integer | 1 | 1-16 | no | Sessions served at the same time (added 2026-11-23). The weights are loaded once; every session slot adds one KV cache of `--n-ctx` positions, and the device memory check at start counts all of them. Each session runs on its own thread; graph runs take turns on the one device, so slots add throughput when heads are waiting on the network or on their own layers, not raw compute. While every slot is busy no new connection is accepted (heads wait in the listen backlog and time out), so the worker never holds more sessions than slots (CWE-400, CWE-770). |
| `--max-sessions` | integer | 0 | 0-1000000000 | no | Stop after this many authenticated connections. 0 serves until stopped. Useful for tests and one-shot jobs. |
| `--recv-timeout-ms` | integer | 10000 | 100-600000 | no | Deadline for each frame from the head. A silent head is dropped after this (CWE-400). Raise it if long prompts take more than 10 s to prefill. |
| `--send-timeout-ms` | integer | 10000 | 100-600000 | no | Deadline for each frame sent to the head. A head that stops reading is dropped (CWE-400). |
| `--accept-timeout-ms` | integer | 1000 | 100-60000 | no | Poll interval for new connections, and the TLS handshake deadline (slowloris defence). Also how quickly the worker notices SIGINT or SIGTERM. |
| `--protocol-range` | `MIN:MAX` | `1:1` | decimal, `1 <= MIN <= MAX <= 1000` | no | PRC-F-09 (built 2026-12-12). Stage-protocol versions this tail speaks. Used only when a head announces its own range in the signed Open; the tail answers the highest common version in its signed Ack, or refuses with a signed `UnsupportedVersion` before the plan is consumed. A head that sends the legacy Open is served as before (version 1). See [protocol-v0.2.md](../../P2P-AI-Distributed/CPP/protocol/protocol-v0.2.md) section 8. |
| `--next` | `PEER_ID=IPV4:PORT`, repeatable | none | each peer once, at most 64, not this node | for a middle stage | Address book of the stages this worker may connect to (2026-12-26). The signed plan names the next peer, this list its address. A peer that is not listed is refused, so a plan cannot send this node anywhere else (CWE-918). |
| `--next-codec` | `none`, `lz4`, `zstd`, `adaptive`, `f16` | `none` | | no | How a middle stage sends activations on. Same meaning as the head's `--activation-codec`; `f16` needs `--protocol-range` with a maximum of 2 or more. |
| `--connect-timeout-ms` | integer | 5000 | 100-60000 | no | A middle stage's limit for connecting to the next stage. |
| `--accept-compressed` | `on` or `off` | `off` | | no | Accept lz4 and zstd activations from the stage before. The unpacked size is checked against the tensor size before anything is unpacked (CWE-409). |
| `--queue` | integer | 0 | 0-256 | no | Authenticated connections that may wait for a free slot. 0 keeps the old behaviour: nothing waits in the worker. The next free slot goes to the peer with the fewest running sessions, then to the one served longest ago (CWE-400). |
| `--queue-timeout-ms` | integer | 10000 | 100-600000 | no | Longest wait in the queue; then the connection is closed. |
| `--sessions-per-peer` | integer | 0 (no cap) | 0-16 | no | Most sessions one peer may run at the same time (CWE-770). Needs `--queue`. |
| `--help`, `-h` | | | | | Print usage and exit 0. Must be the only argument. |
| `--print-public-key` | path | | seed file | | Separate mode: print the node's Ed25519 **public** key (64 hex characters) for a seed file and exit 0, without starting the worker. The seed goes through the same checks as `--identity-seed`. Must be the first argument, followed only by the seed path. Use it to add this node to its peers' trust files. The seed itself is never printed. |

There is deliberately **no plaintext mode** and no way to turn off client-certificate verification. The `allow_plaintext_dev_only` setting used by the plaintext protocol tests is not reachable from this binary (CWE-319).

## Environment variables
None are read. All configuration comes from flags, so it is visible in the service definition and review.

## Signals
| Signal | Effect |
|---|---|
| `SIGINT`, `SIGTERM` | Stop accepting new connections. A session in progress runs to its end, or until one of its receive or send deadlines expires. Then the worker prints the stats line and exits 0. With the default deadlines a stop takes at most about `--accept-timeout-ms` when idle. |
| `SIGPIPE` | Ignored. A head that disconnects mid-write cannot kill the worker. |

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Clean stop (signal or `--max-sessions` reached), `--help`, or `--print-public-key` succeeded. |
| 1 | Runtime error: the model failed to load (wrong file, SHA-256 mismatch, built without llama.cpp) or the listener could not start (bad TLS files, port in use). |
| 2 | Usage or configuration error: a bad or missing flag, an unusable identity seed, a bad trust file, a trusted gateway without a key, or `--layers` that do not end at the model's last layer on a worker without `--next`. |

## Output
After the model loads, one line says where the stage runs, for example `stage layers 12:24 on Vulkan0 (backend vulkan): weights 234 MiB (0 MiB of them in host memory), kv cache 6 MiB for 1 session(s)`. The KV figure is the total of all `--sessions` slots. The device name comes from the driver and is cut to printable ASCII (CWE-117).

Everything else goes to stderr, one line per event, starting with a UTC timestamp (NIST AU-3). Peer-supplied text (the certificate's peer id, already limited to `[A-Za-z0-9._-]`) is sanitized as well: control characters and non-ASCII bytes become `?` and the value is capped at 128 characters, so a crafted certificate cannot forge log lines (CWE-117). Error details from the protocol are not logged, only the error code, because details can echo peer-controlled values.

```
2026-11-02T09:00:00Z event=listening port=7443 slots=1
2026-11-02T09:00:05Z event=connection_accepted peer=node-a slot=0
2026-11-02T09:00:09Z event=session_ok peer=node-a session=9100 steps=33 slot=0
2026-11-02T09:01:12Z event=handshake_failed code=InvalidArgument
2026-11-02T09:02:40Z event=connection_accepted peer=node-c slot=0
2026-11-02T09:02:40Z event=session_rejected peer=node-c code=NotAssigned steps=0 slot=0
stage worker stopped: sessions_ok=1 sessions_rejected=1 handshakes_failed=1 steps=33
```

| Event | Meaning |
|---|---|
| `listening` | The listener is up on `port`; `slots` is `--sessions`. Every connection line also names the `slot` (KV cache) the session used. |
| `handshake_failed` | A TCP client did not complete mTLS: wrong CA, revoked or missing certificate, or too slow. The connection never reached the protocol. The code is `InvalidArgument` for every TLS verification failure; the OpenSSL reason is not logged. |
| `connection_accepted` | mTLS succeeded. `peer` is the peer id from the verified certificate's SPIFFE ID. The client is not authorized yet. |
| `queue_refused`, `queue_expired` | A waiting connection was closed: the queue, or the share of this peer in it, was full; or it waited longer than `--queue-timeout-ms`. |
| `session_ok` | The plan verified and the session ended normally. `steps` is the number of tail compute steps. |
| `session_rejected` | The session was refused or failed. Common codes: `PlanReplay` (plan already used), `NotAssigned` (the certificate does not match the plan's head, or the plan does not give this node its layers), `UntrustedSigner`, `BadSignature`, `PlanExpired`, `ModelNotAllowed`, `ResourceExhausted` (ledger full or unwritable). |

Forward stderr to your log pipeline (journald, a container log driver) and alert on bursts of `handshake_failed` or `session_rejected`.

## Examples
Create this node's identity and print the public key that peers put in their trust files:
```
umask 077
openssl rand -hex 32 > /etc/p2p/node-b.seed   # 32 random bytes from the OpenSSL CSPRNG, as 64 hex characters
p2p_stage_worker --print-public-key /etc/p2p/node-b.seed
```

Basic, local test with a head on the same machine:
```
p2p_stage_worker --listen 127.0.0.1:7443 \
  --ca /etc/p2p/ca.pem --cert /etc/p2p/node-b.pem --key /etc/p2p/node-b.key \
  --peer-id node-b --identity-seed /etc/p2p/node-b.seed --trust /etc/p2p/trust.txt \
  --trusted-gateway gateway-1 \
  --model /models/qwen2.5-0.5b.gguf --model-sha256 3f0a...c9 --layers 12:24 \
  --ledger /var/lib/p2p-worker/ledger
```

Common, serving other machines with revocation and a model pin:
```
p2p_stage_worker --listen 0.0.0.0:7443 \
  --ca /etc/p2p/ca.pem --cert /etc/p2p/node-b.pem --key /etc/p2p/node-b.key --crl /etc/p2p/ca.crl \
  --peer-id node-b --identity-seed /etc/p2p/node-b.seed --trust /etc/p2p/trust.txt \
  --trusted-gateway gateway-1 --trusted-gateway gateway-2 \
  --model /models/qwen2.5-0.5b.gguf --model-sha256 3f0a...c9 --allow-digest 3f0a...c9 --layers 12:24 \
  --ledger /var/lib/p2p-worker/ledger --threads 8
```

Advanced, long prompts on slow CPUs and a fixed number of sessions (for a batch job or a test):
```
p2p_stage_worker ... --n-ctx 4096 --recv-timeout-ms 60000 --send-timeout-ms 20000 --max-sessions 100
```

A middle stage (layers 8 to 16) that passes on to node-c, with a fair queue:
```
p2p_stage_worker ... --layers 8:16 --next node-c=10.0.0.13:7443 --protocol-range 1:2 --next-codec f16 \
  --accept-compressed on --sessions 4 --queue 16 --sessions-per-peer 2
```

A systemd unit should add the usual sandboxing: `User=p2p-worker`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/p2p-worker`, `PrivateTmp=yes`, `CapabilityBoundingSet=` (empty), and `UMask=0077`.

## Security notes
* **Authentication:** TLS 1.3 with a mandatory client certificate from `--ca` (CWE-287, CWE-295, NIST IA-3), then a gateway-signed plan that must name this node, its layer range, an allowed model digest, a session id, and the head's peer id, which must equal the SPIFFE ID in the head's certificate (CWE-290, CWE-345).
* **Replay:** one protocol server lives for the whole process, so its replay cache covers every session. The persistent ledger covers restarts (CWE-294). Expired entries are dropped, so the ledger stays bounded and never fills up on a long-running worker.
* **Availability:** every accept, handshake, send and receive has a deadline, and at most `--sessions` sessions run at a time; nothing is accepted while every slot is busy (CWE-400, NIST SC-5). A failed handshake or session never stops the worker.
* **Concurrent sessions:** each slot is its own KV cache, zeroed before and after every session, so one session never sees another's cached keys and values (CWE-226, CWE-200). Graph runs share one ggml scheduler and take one lock. The replay check, plan authorization and ledger record happen under one lock, so two heads that open the same plan at the same time get one session between them (CWE-362, CWE-294). The audit log is written under a lock, so lines never interleave.
* **Secrets and trust:** the identity seed and the trust file are opened first and then checked with `fstat` on the opened file, so the checked file is the file that is read (no check-then-open race, CWE-367). The seed is refused when group or others can access it and is wiped after use (CWE-226). The trust file is refused when group or others can write it. The TLS key is read by OpenSSL from `--key`; keep it 0600.
* **Model integrity:** the model file is hashed at start and must match `--model-sha256`, and plans may only name that digest, so a swapped file or a plan for another model is never served (CWE-494).
* **Not a compliance claim.** These controls follow NIST SP 800-53 (SC-8, SC-13, IA-3, AC-3, AU-2, AU-3) and OWASP ASVS V9, but formal compliance needs an assessment.

## Limitations
* POSIX and Windows. IPv4 only. Up to 16 sessions per process (`--sessions`); their graph runs take turns on one device, so more slots do not add compute, and each slot costs one KV cache of memory.
* Tail stage only, two stages, Qwen2, Qwen3 or Qwen3 MoE (`qwen3moe`) GGUF, greedy decoding (see sharded-inference.md). One device per stage.
* The tail's output is trusted: a malicious tail can return wrong tokens.
* No live reload. Restart to pick up a new CRL, trust file or certificate.
* The ledger relies on the wall clock. Do not step the clock backwards by more than a plan's lifetime (use NTP slewing).

## Troubleshooting
| Message | Cause and fix |
|---|---|
| `error: identity seed file must not be accessible by group or others (chmod 600)` | `chmod 600` the seed file and make sure the worker user owns it. |
| `error: trust file must not be writable by group or others` | `chmod 644` (or stricter) the trust file and make root or the deploy user its owner. |
| `error: trusted gateway 'X' has no key in the trust file` | Add a `X <public-key-hex>` line to the trust file, or remove the `--trusted-gateway`. |
| `error: model load failed [InvalidTransition]: built without llama.cpp/ggml` | Rebuild with `-DP2PGPU_WITH_LLAMA=ON`. |
| `error: model load failed [DeviceInvalid]: vulkan backend was not built into this binary ...` | Rebuild with `-DP2PGPU_LLAMA_VULKAN=ON` (or the flag for your `--backend`). |
| `error: model load failed [DeviceInvalid]: ... no vulkan device was found at runtime` | The GPU driver's Vulkan loader or driver is missing, or the container has no GPU device. Check with `vulkaninfo --summary`. |
| `error: model load failed [ResourceExhausted]: stage needs about N MiB on Vulkan0 ...` | The GPU has too little free memory for these layers. Give this stage fewer layers, lower `--n-ctx` or `--sessions`, or close what else uses the GPU. |
| `error: --allow-digest: must equal --model-sha256` | Remove `--allow-digest`, or set it to the pinned digest. Run one worker per model. |
| `error: model load failed [...]` with a SHA-256 message | The file on disk is not the pinned model. Re-download it or correct `--model-sha256`. |
| `error: --layers A:B is not the tail of this model` | `B` must equal the model's layer count (the message shows it). |
| `error: listen failed` | Port in use, or a TLS file is unreadable, or the key does not match the certificate. |
| `event=handshake_failed` on every connection | The head's certificate is not from `--ca`, is revoked in `--crl`, has no `spiffe://.../peer/<id>` URI SAN (for example an old certificate with the id in the CN only), is outside `--trust-domain`, or the head does not trust this node's certificate. |
| `event=session_rejected ... code=NotAssigned` | The head's SPIFFE peer id differs from `stages[0].peer_id` in the plan, or the plan's tail layer range differs from `--layers`. |
| `event=session_rejected ... code=PlanReplay` | The plan was already used. The gateway must issue a fresh plan (new id and nonce) for every session. |
| `event=session_rejected ... code=ResourceExhausted` | The ledger has 4096 unexpired plans, or its directory is not writable. Shorten plan lifetimes or check disk space and permissions. |
