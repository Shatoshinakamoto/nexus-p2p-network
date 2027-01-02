# `p2p_stage_head`

## Purpose
Runs the **head stage** of a layer-sharded model: the first layers of a pinned GGUF file on this machine, the rest on one or more [`p2p_stage_worker`](p2p-stage-worker.md) stages (two stages, or since 2026-12-26 a chain of 3 to 64, see [pipeline-chains.md](../features/pipeline-chains.md)). It takes an execution plan signed by a gateway (the `plan_b64` value from the Go gateway's `POST /v1/admin/plans`, see [features/gateway-plan-signing.md](../features/gateway-plan-signing.md)), checks the plan itself, loads only its own layers and the tokenizer, connects to the tail over mutually authenticated TLS 1.3, generates greedily, and prints the text. This is the head-side driver of distributed inference (REQUIREMENTS R-007). The protocol is described in [`sharded-inference.md`](../../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md).

It has two modes:
- **One request** (the default, `--mode once`): one run serves one prompt with one plan, then exits.
- **Resident** (`--mode serve`, added 2026-11-23): the head loads its layers once, then answers one request after another from stdin in the [serve protocol](#serve-protocol---mode-serve). [p2pshard](p2pshard.md) uses this by default, so a big model is not reloaded for every answer. On the maintainer PC that reload was about a minute per answer for a 32B model.

Plans are single-use in both modes: the tail refuses a plan it has already served, so every request needs a new plan.

## Synopsis
```
p2p_stage_head --connect IPV4:PORT | --next PEER_ID=IPV4:PORT ... --ca CA.pem --cert NODE.pem --key NODE.key [--crl CRL.pem]
               [--trust-domain DOMAIN]
               --peer-id ID --identity-seed SEED.hex --trust TRUST.txt --trusted-gateway ID...
               --model MODEL.gguf --model-sha256 HEX [--prompt-format raw|chatml]
               --plan PLAN.b64 --prompt-file PATH|-          (one request, the default)
             | --mode serve [--layers BEGIN:END]              (resident: requests on stdin)
               [--max-new-tokens N] [--n-ctx N] [--threads N] [--backend NAME] [--gpu-device N]
               [--connect-timeout-ms N] [--recv-timeout-ms N] [--send-timeout-ms N]
               [--stream on|off] [--protocol-range MIN:MAX]
               [--activation-codec none|lz4|zstd|adaptive|f16] [--probe on|off]
               [--failover-plan PLAN.b64 ...] [--checkpoint PATH --checkpoint-key KEY.hex]
               [--checkpoint-every N] [--resume on|off] [--replay fast|exact]          (one request only)
p2p_stage_head --help
```

## Build
Built with the worker when OpenSSL is found (`P2PGPU_ENABLE_MTLS=ON`, the default), on POSIX and, since 2026-11-23, on Windows (MinGW-w64/MSYS2: install `mingw-w64-x86_64-openssl`; Winsock sockets, Windows ACL checks for the seed and trust files). OpenSSL 3.x and 4.x both work. Real compute needs `-DP2PGPU_WITH_LLAMA=ON`; without it the binary still builds and exits 1 with `built without llama.cpp/ggml` when it tries to load the model.
```
cmake -S P2P-AI-Distributed/CPP -B build -DP2PGPU_WITH_LLAMA=ON
cmake --build build --target p2p_stage_head p2p_stage_worker
```

## Privileges
Run it as an **unprivileged** user. It needs read access to the TLS files, the identity seed (mode 0600 or stricter, owned by that user), the trust file, the plan file, the prompt file and the model. It opens one outgoing TCP connection and listens on nothing.

## Options
Every flag takes exactly one value. `--trusted-gateway` is repeatable. Unknown flags, a flag without a value and stray arguments are usage errors (exit 2). There is no plaintext mode and no way to turn off certificate verification (CWE-319, CWE-295).

| Flag | Type | Default | Allowed values | Required | Description and security impact |
|---|---|---|---|---|---|
| `--connect` | `IPV4:PORT` | none | IPv4 literal, port 1-65535 | yes, unless `--next` is given | The stage 1 worker's address. Hostnames are not supported; the tail's certificate must have a SAN for this IP. |
| `--next` | `PEER_ID=IPV4:PORT`, repeatable | none | each peer once, at most 64 | instead of `--connect` | Address book (2026-12-26). The signed plan names the peer that runs stage 1, this list says where it is. A plan that names a peer that is not listed is refused, so a plan can never make the head connect to an address of its own choice (CWE-918). Needed when plans name different machines, for example with `--failover-plan` or with the gateway's `check_stages`. |
| `--ca` | path | none | PEM file | yes | Cluster CA. Only a tail with a certificate from this CA is accepted (CWE-295). |
| `--cert` | path | none | PEM file | yes | This node's certificate. Its one URI SAN must be `spiffe://<trust-domain>/peer/<--peer-id>`, because the tail checks that peer id against the plan's stage 0 (CWE-290). The CN is ignored. |
| `--key` | path | none | PEM private key | yes | Private key for `--cert`. Secret: keep it 0600. |
| `--crl` | path | empty (off) | PEM CRL | no | Turns revocation checking on for the tail's certificate (CWE-299). |
| `--trust-domain` | string | empty (any) | `[a-z0-9._-]{1,255}` | no | SPIFFE trust domain the tail's certificate must be in. Empty accepts any trust domain under `--ca` (CWE-295). |
| `--peer-id` | string | none | `[A-Za-z0-9._-]{1,128}` (no `:`, because a SPIFFE ID cannot carry it) | yes | This node's id in plans and in its certificate's SPIFFE ID. The plan must name it as stage 0. |
| `--identity-seed` | path | none | 64 hex characters, mode 0600 | yes | This node's Ed25519 signing key seed; it signs every frame sent to the tail. Secret. Same checks as the worker's ([stage-worker-files.md](../files/stage-worker-files.md#identity-seed)). |
| `--trust` | path | none | trust file | yes | Pinned keys: the gateways that sign plans and the **tail** (its frames are verified with its key). Format: [stage-worker-files.md](../files/stage-worker-files.md#trust-file). |
| `--trusted-gateway` | string, repeatable | none | `[A-Za-z0-9._:-]{1,128}`, must have a key in `--trust` | yes | Gateways whose plans this head accepts (deny by default, NIST AC-3). |
| `--mode` | `once` or `serve` | `once` | | no | `once`: one plan and one prompt from files, then exit. `serve`: resident head; see [Serve protocol](#serve-protocol---mode-serve). With `serve`, `--plan` and `--prompt-file` are refused, because every request carries its own. |
| `--layers` | `BEGIN:END` | none (load with the first plan) | `0 <= BEGIN < END <= 100000`, decimal | no, `serve` only | Loads these layers at start, before the `READY` line, so the first answer is as fast as the others. Every plan must then give this node exactly this range, or it is refused with `NotAssigned`. Without it, the first authorized plan decides the range and later plans must match it. |
| `--plan` | path | none | regular file, at most 32 KiB | yes (`once`) | The plan as standard base64 (the gateway's `plan_b64` value). Line breaks are allowed; anything else, or the whole JSON answer, is refused. Plans are public, so the file needs no special mode. |
| `--model` | path | none | GGUF file (qwen2, qwen3 or qwen3moe) | yes | Model file. Only the plan's stage-0 layers are loaded, plus the tokenizer vocabulary. |
| `--model-sha256` | hex | none | 64 hex characters | yes | SHA-256 of the model file. The plan must name this digest, and the file is hashed and must match before anything parses it (CWE-494). |
| `--prompt-file` | path or `-` | none | regular file or stdin, 1 byte to 1 MiB | yes (`once`) | The prompt. `-` reads stdin. The prompt is never logged. |
| `--prompt-format` | `raw` or `chatml` | `raw` | | no | `raw`: the file is plain text, tokenized as is. `chatml` (added 2026-11-23, used by [p2pshard](p2pshard.md)): one chat turn per line, `ROLE<TAB>BASE64(content)`, roles `system`, `user`, `assistant`, 1-512 turns, CRLF accepted, blank lines skipped, strict base64. The head renders `<\|im_start\|>role\ncontent<\|im_end\|>` per turn and ends with the assistant start, inserting the markers **by token id**, while the content is tokenized with special-token parsing off. SECURITY: text in a message can never open or close a turn (CWE-74); a model without the ChatML control tokens is refused (`ModelNotAllowed`). |
| `--prompt` | | | | | Refused on purpose: a prompt on the command line is visible to every local user in the process list (CWE-214). |
| `--max-new-tokens` | integer | 64 | 1-4096 | no | Most tokens to generate (`once`; in `serve` each request names its own, 1-4096). Generation also stops at the model's end-of-generation token. |
| `--n-ctx` | integer | 512 | 16-32768 | no | Context length for this stage's KV cache. The tail's `--n-ctx` must be at least prompt plus generated tokens too. |
| `--max-model-bytes` | integer | 8589934592 (8 GiB) | 1048576-4398046511104 | no | Largest GGUF file this stage loads (added 2026-11-23). Raise it for a big model, for example to the file's exact size; p2pshard and `p2psplit` do that for files over 8 GiB. Bounds what an unexpected file can make the stage map (CWE-770). |
| `--threads` | integer | 0 | 0-1024 | no | Compute threads; 0 uses every hardware thread. |
| `--backend` | name | `cpu` | `cpu`, `vulkan`, `rocm` (or `hip`), `cuda`, `metal` | no | Compute device kind for this stage. A GPU kind puts the stage's weights and KV cache in that GPU's memory. The kind must be compiled in (`-DP2PGPU_LLAMA_VULKAN=ON` and so on) and a device of that kind must be present, otherwise the binary exits 1 (`DeviceInvalid`). It never falls back to the CPU or to another GPU kind, so a node cannot report GPU capacity it is not using. `auto` and lists are refused (exit 2). |
| `--gpu-device` | integer | 0 | 0-63 | no | Which device of `--backend` to use, counted from 0 in the driver's order (`Vulkan0`, `Vulkan1`, ...). Ignored for `cpu`. A number past the last device is refused (`DeviceInvalid`). The startup line names the device that was picked. |
| `--connect-timeout-ms` | integer | 5000 | 100-60000 | no | Deadline for the TCP connect and TLS handshake (CWE-400). |
| `--recv-timeout-ms` | integer | 30000 | 100-600000 | no | Deadline for each frame from the tail. Raise it for long prompts on slow tails. |
| `--send-timeout-ms` | integer | 10000 | 100-600000 | no | Deadline for each frame sent to the tail. |
| `--stream` | `on` or `off` | `off` | | no, `once` only | PRC-F-10 (built 2026-12-12). `on` prints each generated token's text to stdout as it arrives (control characters removed per piece, CWE-150) instead of all at the end. Refused with `--mode serve`, which streams per request (`RUNS`). |
| `--protocol-range` | `MIN:MAX` | off (legacy Open) | decimal, `1 <= MIN <= MAX <= 1000` | no | PRC-F-09 (built 2026-12-12). Announces this range of stage-protocol versions in the signed Open and uses the version the tail selects ([protocol-v0.2.md](../../P2P-AI-Distributed/CPP/protocol/protocol-v0.2.md) section 8). Off by default because a tail built before PRC-F-09 refuses a negotiating Open. Versions of this build: 1, and since 2026-12-26 also 2 (link probe and f16 activations). |
| `--activation-codec` | `none`, `lz4`, `zstd`, `adaptive`, `f16` | `none` | | no | How activations go to the next stage (2026-12-26). `adaptive` measures and picks none, lz4 or zstd per frame. `f16` halves the bytes and is slightly lossy; it needs `--protocol-range` with a maximum of 2 or more. The next stage must accept compressed frames (`--accept-compressed on`), else the head sends them plain. Figures: [split-pipeline-benchmarks.md](../features/split-pipeline-benchmarks.md). |
| `--probe` | `on` or `off` | `off` | | no | Measures the link to stage 1 right after the Open (at most 64 frames and 256 KiB, both sides enforce it) and prints one status line. Needs `--protocol-range` with a maximum of 2 or more. The measurement also starts `adaptive` with the real speed. |
| `--failover-plan` | path, repeatable | none | at most 7 | no, `once` only | Further plans, used in this order when a session is lost. The new pipeline gets the prompt and the tokens so far and goes on. Every plan is checked like the first, must name the same model and is used once (CWE-294). |
| `--checkpoint` | path | none | writable directory | no, `once` only | Keeps the running answer in this file, encrypted with `--checkpoint-key` (XChaCha20-Poly1305, new random nonce per write, mode 0600, atomic replace; CWE-311, CWE-732). Removed when the answer is complete. **Not FIPS-approved**: do not use it where FIPS is required. |
| `--checkpoint-key` | path | none | 64 hex characters, mode 0600 | with `--checkpoint` | Key of the checkpoint file. Secret. Create it with `openssl rand -hex 32`. |
| `--checkpoint-every` | integer | 16 | 1-4096 | no | New tokens between two saves. A crash repeats at most this many tokens. |
| `--resume` | `on` or `off` | `off` | | no | Goes on from `--checkpoint` instead of `--prompt-file`. Needs a new plan for the same model. A changed, truncated or foreign file is refused (`BadSignature`, CWE-354). |
| `--replay` | `fast` or `exact` | `fast` | | no | How a new pipeline is fed the tokens it already produced. `fast` sends them as one prompt. `exact` sends them one by one as in the first run: slower, but the numbers round the same way, so the rest of the answer is the same token for token on the same hardware. |
| `--help`, `-h` | | | | | Print usage and exit 0. |

## What is checked, in order
1. Flags (exit 2 on any problem).
2. The identity seed and the trust file; every `--trusted-gateway` must have a key.
3. The plan: strict base64, then the bounded, canonical-only plan decoder.
4. The head's own authorization of the plan, before the model is loaded or the network is touched: a trusted gateway signed it (pinned key), its lifetime is at most 3600 s and it has not expired (30 s clock skew), its model digest equals `--model-sha256`, it has 2 to 64 stages, this node is stage 0 on device 0, every stage is a different peer, and the trust file has the key of stage 1.
5. The prompt (size bounds).
6. The model: hashed against `--model-sha256`, validated, and only stage 0's layers loaded; then the tokenizer; the model's layer count must equal the plan's.
7. The connection: mTLS, and the peer id in the tail's certificate (its SPIFFE ID, in `--trust-domain` when set) must equal the plan's stage-1 peer id. Every frame from the tail must be signed by that peer's key.

## Serve protocol (`--mode serve`)
Between the head and the program that started it, over the head's stdin and stdout, in binary mode (also on Windows). stdout carries only these lines and the answer bytes. stderr keeps the usual status lines.

| Direction | Line | Then |
|---|---|---|
| head to parent, once | `P2PHEAD1 READY <layer_begin> <layer_end>` (`0 0` until the first plan loads the layers) | |
| parent to head, per request | `P2PHEAD1 RUN <plan_bytes> <prompt_bytes> <max_new_tokens>` | the plan (`plan_b64` text), then the prompt in `--prompt-format` |
| head to parent | `P2PHEAD1 OK <text_bytes> <tokens> <hit_eos 0\|1> <prompt_tokens>` | the generated text (control characters removed) |
| head to parent | `P2PHEAD1 ERR <1\|2> <detail_bytes>` | a short status text (1 runtime, 2 plan or request), printable ASCII, at most 300 bytes |
| parent to head, per request (streaming, PRC-F-10) | `P2PHEAD1 RUNS <plan_bytes> <prompt_bytes> <max_new_tokens>` | same payload as `RUN` |
| head to parent, per token, before the final line | `P2PHEAD1 TOKEN <text_bytes>` | that many text bytes (1 to 256; a longer piece is split, an empty piece is skipped). At most 1 MiB of text per request, beyond that the request is cancelled. The final `OK` then carries `<text_bytes>` 0 |
| parent to head, while a request runs (PRC-E-16, PRC-F-11) | `P2PHEAD1 CANCEL` | nothing. The head stops between steps, sends the sealed Cancel to the tail (which frees its slot), and answers `P2PHEAD1 CANCELLED <text_bytes> <tokens> <prompt_tokens>` + text (text_bytes 0 when streaming) |

While a request runs, the only thing the parent may write is the single line `P2PHEAD1 CANCEL`; closing stdin has the same effect (the parent is gone, the session is cancelled). Any other byte is a desynchronized stream: the run is cancelled, the head answers `ERR 2` and exits 2. The parent must therefore wait for the answer before it sends the next request. On Windows the watcher polls the stdin pipe and has not been compiled or run yet (cloud build on Linux only). Every line ends with `\n` and is at most 128 bytes. Request fields are decimal with no sign or leading zero: plan 1 to 32768 bytes, prompt 1 to 1048576 bytes, max_new_tokens 1-4096. A malformed request line means the stream is out of step: the head answers `ERR 2` and exits 2. EOF on stdin ends the head with exit 0. A refused plan or a failed session is only an `ERR` answer; the head keeps its layers and waits for the next request. If the layers cannot be loaded on the first plan, the head answers `ERR 1` and exits 1.

Each request's plan goes through the same checks as a one-shot plan (steps 3 and 4 below), plus a check that it assigns the loaded layer range. The tail still enforces single use. So a resident head authorizes exactly what a one-shot head does.

## Environment variables
None are read.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Text generated, or `--help`. In `serve` mode: stdin closed. |
| 1 | Runtime error: the model or tokenizer failed to load (wrong file, built without llama.cpp), the connection failed, or the session failed (for example the tail refused the plan as already used: `session failed [PlanReplay]`). |
| 3 | The session was cancelled (SIGINT or SIGTERM while it ran, PRC-E-16, PRC-F-11): the sealed Cancel went to the tail and the text produced so far was printed. |
| 2 | Usage, configuration or plan error: bad flags, unusable seed or trust file, the plan was refused (with its error code), an empty or oversized prompt, or a model whose layer count differs from the plan. |

## Output
stdout carries only the generated text and a final newline. Model output is untrusted data, so control characters other than newline and tab are removed before it reaches a terminal (CWE-150). stderr carries status lines, with peer ids sanitized (CWE-117) and never the prompt or the output:
```
stage head: plan_id=11052569314641901747 session_id=11287785560969723344 layers=0:12 next=node-b prompt_tokens=9
stage head: done tokens=42 hit_eos=true remote_steps=51
```
Errors are one line, for example `error: plan refused [PlanExpired]: ...` or `error: session failed [...]: ...`. When the tail refuses a session after it has verified the head's signed Open, it sends a signed Error frame, and the head prints the tail's reason: `error: session failed [PlanReplay]: tail refused: PlanReplay`. A refusal before that point (a bad head signature, or a certificate that is not the plan's stage 0) is unsigned on purpose, so the head prints `session failed [InvalidTransition]: tail rejected session`, and the reason is only in the tail's log (`event=session_rejected ... code=...`). See [protocol-v0.2.md](../../P2P-AI-Distributed/CPP/protocol/protocol-v0.2.md) section 7.

## Examples
Sign a plan on the gateway and keep only its `plan_b64` value:
```bash
curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"model":{"name":"qwen2.5:0.5b","digest":"7671c0c3...daf6ed","layer_count":24},
       "stages":[{"peer_id":"node-a","device_index":0,"layer_begin":0,"layer_end":12},
                 {"peer_id":"node-b","device_index":0,"layer_begin":12,"layer_end":24}]}' \
  https://gateway.example.org/v1/admin/plans | jq -r .plan_b64 > /run/p2p/plan.b64
```

Run the head against the tail at 10.0.0.12:
```bash
printf 'Explain layer sharding in one sentence.' > /run/p2p/prompt.txt
p2p_stage_head --connect 10.0.0.12:7443 \
  --ca /etc/p2p/ca.pem --cert /etc/p2p/node-a.pem --key /etc/p2p/node-a.key \
  --peer-id node-a --identity-seed /etc/p2p/node-a.seed --trust /etc/p2p/trust.txt \
  --trusted-gateway gw-1 --plan /run/p2p/plan.b64 \
  --model /models/qwen2.5-0.5b.gguf --model-sha256 7671c0c3...daf6ed \
  --prompt-file /run/p2p/prompt.txt --max-new-tokens 64
```

A long prompt from stdin, with more room and a CRL:
```bash
cat question.txt | p2p_stage_head ... --crl /etc/p2p/ca.crl --prompt-file - \
  --n-ctx 4096 --max-new-tokens 512 --recv-timeout-ms 120000
```

Three stages, half-precision activations, an answer that survives a crash of the head or of a stage:
```bash
p2p_stage_head --next node-b=10.0.0.12:7443 --next node-d=10.0.0.14:7443 --protocol-range 1:2 \
  --activation-codec f16 --probe on --plan plan1.b64 --failover-plan plan2.b64 \
  --checkpoint /var/lib/p2p/answer.ckpt --checkpoint-key /etc/p2p/ckpt.key --replay exact ...
# after a crash of the head, with a freshly signed plan:
p2p_stage_head --next node-b=10.0.0.12:7443 --plan plan3.b64 --resume on \
  --checkpoint /var/lib/p2p/answer.ckpt --checkpoint-key /etc/p2p/ckpt.key ...
```

The trust file of the head names the gateway and the tail (the worker's own trust file names the gateway and this head):
```
# gw-1: production gateway plan key (GET /v1/admin/plans/key), added 2026-11-08
gw-1    07266d3dad0a9edbd3cb4c9adee3dedffb67e51d30983508c2c5dd88a9ebeabf
# node-b: tail worker, key from p2p_stage_worker --print-public-key, added 2026-11-08
node-b  8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c
```
(The keys above are examples.)

## Security notes
* **Authorization before work:** the plan is verified against pinned keys and checked for this node, this model and its lifetime before the model file is parsed or the network is used (CWE-345, CWE-347, NIST AC-3).
* **Authentication:** mTLS with the tail's SPIFFE peer id bound to the plan, and every protocol frame signed both ways (CWE-287, CWE-290, NIST IA-3, SC-8).
* **Replay:** plans are single-use at the tail (its ledger); the head never retries a plan (CWE-294).
* **Prompt confidentiality:** the prompt never appears on the command line or in logs (CWE-214, CWE-532). It does travel to the tail as activations, inside TLS. The tail sees enough to reconstruct the generated text; join only tails you trust.
* **Bounds:** plan file 32 KiB, prompt 1 MiB, at most 4096 new tokens, deadlines on connect, send and receive (CWE-400, CWE-770). In `serve` mode every length on stdin is checked before a byte of it is read, and protocol lines are capped at 128 bytes.
* **Resident mode** changes no authorization: each request's plan is verified on its own, the prompt arrives on a private pipe from the parent (never argv or a file), and the KV cache is reset at the start of every session, so one request's context never reaches the next.
* **Not a compliance claim.** Formal compliance needs an assessment.

## Limitations
* POSIX and Windows (the options of 2026-12-26 have run on Linux only), IPv4 only, 2 to 64 stages, Qwen2, Qwen3 or Qwen3 MoE (`qwen3moe`) GGUF, greedy decoding, one device per stage (`--backend`, `--gpu-device`).
* Token streaming is per token frame on the local serve protocol and with `--stream on`; the HTTP/SSE leg from the gateway to the caller is the gateway's (not built for sharded sessions).
* A tail that is slow to answer delays a cancel by at most one step (`--recv-timeout-ms`): cancel is checked between steps, never inside one.
* The stdin cancel watcher and the SIGINT/SIGTERM cancel need a real model to run (`p2p_stage_head` needs llama.cpp); they are covered by the mock-compute tests of `StageHead` (loopback and mTLS) and by the serve-line unit tests, not by a run of the binary.
* The tail's output is trusted: a malicious tail can return wrong tokens.
* The model path is opened twice (layers, then tokenizer); keep the model directory writable only by its owner.
* The gateway reaches the head through [p2pshard](p2pshard.md). Checkpoints and failover plans are for direct runs; through the gateway a lost session is an error and the caller asks again.
* Has not run between two machines yet. The unit test runs head and worker in one process over loopback mTLS; [`scripts/p2p.py docker-sharded`](p2p-docker-sharded.md) runs them in two containers with a gateway-signed plan and the real model, but has not been run yet.

## Troubleshooting
| Message | Cause and fix |
|---|---|
| `error: --prompt: is not supported ...` | Put the prompt in a file and use `--prompt-file`, or pipe it with `--prompt-file -`. |
| `error: plan refused [InvalidPlan]: plan is not valid base64 ...` | The file must hold only the `plan_b64` value (`jq -r .plan_b64`), not the JSON answer. |
| `error: plan refused [UntrustedSigner]` | The plan's gateway id is not a `--trusted-gateway`, or the trust file has no key for the tail. |
| `error: plan refused [BadSignature]` | The trust file has another key for that gateway id. Compare with `GET /v1/admin/plans/key`. |
| `error: plan refused [PlanExpired]` or `[PlanTtlTooLong]` | Sign a new plan; keep `ttl_s` at most 3600. |
| `error: plan refused [ModelNotAllowed]` | The plan's model digest is not `--model-sha256`. |
| `error: plan refused [NotAssigned]` | The plan does not make `--peer-id` stage 0, or it names a stage 1 that has no `--next` address. |
| `error: plan refused [DeviceInvalid]` | The plan gives this node a device index other than 0. |
| `error: session failed [PlanReplay]` (or `PlanExpired`, `BadSignature`, `UntrustedSigner`, `ModelNotAllowed`, `NotAssigned`, `ResourceExhausted`) | The tail refused the session and signed its reason. `PlanReplay`: the plan was already used, so sign a new one. `PlanExpired`: sign a new plan, or check both clocks. `BadSignature` or `UntrustedSigner`: the tail pins another gateway key or does not trust this gateway id. `ModelNotAllowed`: the tail's `--model-sha256` differs. `NotAssigned`: the plan's layer split does not match the tail's `--layers`. `ResourceExhausted`: the prompt plus output is over the tail's context. |
| `error: session failed [InvalidTransition]: tail rejected session` | The tail refused before it trusted this head: this head's certificate has no SPIFFE ID or its peer id is not the plan's stage 0, or the head's identity seed is not the key the tail pins for it. The tail's log names the reason. |
| `error: session failed [...]` while connecting | The tail's certificate has no SPIFFE ID, is outside `--trust-domain`, or its peer id is not the plan's stage-1 peer, the CA differs, the SAN does not cover the IP, or the tail is down. |
| `error: model load failed [InvalidTransition]: built without llama.cpp/ggml` | Rebuild with `-DP2PGPU_WITH_LLAMA=ON`. |
