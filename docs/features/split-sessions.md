# Split sessions started by the gateway

Added 2026-11-23 (step S5 of the sharded GPU plan). Since 2026-12-26 a split model can have more than two stages, and its
answers are checked: [pipeline-chains.md](pipeline-chains.md), [node-output-checks.md](node-output-checks.md) section 2.

## 1. Overview
A model too big for one GPU can run as two stages of the C++ runtime: the head runs the first layers, and the tail runs the rest on another GPU or machine ([sharded-inference.md](../../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md)). Every session needs an execution plan that the gateway signed. Before this feature, an admin had to call `POST /v1/admin/plans` by hand for every prompt and start `p2p_stage_head` themselves.

Now the admin describes each split model once, in the gateway's pipelines file. A client then asks for that model like any other, through `/api/chat` or `/v1/chat/completions`. The gateway signs a fresh single-use plan for each request and sends it to the head node, `p2pshard`. `p2pshard` runs the head stage with that plan and answers in Ollama format.

## 2. How it works
```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant S as p2pshard (head node)
  participant H as p2p_stage_head
  participant T as p2p_stage_worker (tail)
  S->>G: POST /v1/nodes/register (kind distributed, model)
  C->>G: chat request for the split model
  G->>G: sign a fresh plan (plan_sign.go), audit log
  G->>S: POST /api/chat, HMAC-signed body + X-P2P-Plan
  S->>S: verify signature, window, nonce, validate turns
  S->>H: run with plan.b64 and prompt.chat (0600 temp files)
  H->>H: verify plan (pinned gateway key, digest, own stage)
  H->>T: mTLS session, plan, activations
  T->>T: verify plan, single-use ledger
  T-->>H: next tokens
  H-->>S: generated text (stdout)
  S-->>G: Ollama answer (JSON or NDJSON)
  G-->>C: answer in the client's API format
```

The components are:
- **Gateway** ([sharded_pipelines.go](../../P2P-AI-Gateways/Go/internal/gateway/sharded_pipelines.go)). `GATEWAY_SHARDED_PIPELINES_FILE` lists the split models ([configuration](../configuration/gateway-sharded-pipelines.md)). Routing sends a split model only to the registered `distributed` node named as its `head_node`. Every attempt, retries included, gets a new plan with a new plan id, session id and nonce.
- **p2pshard** ([command](../commands/p2pshard.md), [configuration](../configuration/p2pshard.md)) is a Go program in `P2P-AI-Nodes/Go`. It registers with the gateway, accepts signed requests, and runs one head at a time.
- **p2p_stage_head** with `--prompt-format chatml`. The chat turns arrive as `ROLE<TAB>BASE64` lines. The head renders them as ChatML and inserts the `<|im_start|>`/`<|im_end|>` markers by token id, so text in a message can never open a new turn.
- **p2p_stage_worker** keeps running and serves one session per plan ([command](../commands/p2p-stage-worker.md)).

All four programs run natively on Linux and Windows. The Windows port uses Winsock for mTLS and Windows ACLs for the file checks. On Windows that is the only way to use AMD GPUs through Vulkan, because Docker there cannot reach them.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| A client picks the peers, layers, model or plan lifetime | Plans are signed only from the admin's pipelines file, and the client sends only the model name | NIST AC-3, AC-6 |
| A plan goes to the wrong node | A split model's requests and plans go only to its configured head node. With that node offline the request fails, and no other node is tried | NIST AC-3 |
| A plan is reused | Each attempt gets a fresh random plan id, session id and nonce. The tail's ledger refuses a second use, and the lifetime is short (default 120 s) | CWE-294 |
| Forged or replayed requests to p2pshard | The HMAC-SHA256 signature over timestamp, nonce and body hash uses the shared `GATEWAY_SIGNING_KEY` and is compared in constant time. The timestamp must be within ±300 s and the nonce unused (bounded cache that refuses when full). Nothing is parsed before these checks pass | NIST IA-3, CWE-345, CWE-208, CWE-294 |
| A forged plan | `p2p_stage_head` verifies the Ed25519 signature against the pinned gateway key, the lifetime, the model digest and its own stage before it loads anything | CWE-345, CWE-494 |
| Prompt injection into the chat template | Content is base64 in the prompt file. ChatML markers are inserted by token id, and the text is tokenized with special-token parsing off | CWE-74 |
| Command injection | No shell is used. The argument vector is fixed and built from the operator's config, and the request supplies no arguments | CWE-78, CWE-88 |
| Prompt leaks | The prompt never appears on a command line or in a log. It goes to a 0600 file, created with O_EXCL in a fresh 0700 directory, which is removed after the run | CWE-214, CWE-532, CWE-377 |
| Resource exhaustion | Body ≤ 2 MiB, prompt ≤ 1 MiB, 512 turns, output ≤ 4 MiB, stderr ≤ 64 KiB, run deadline with kill. A head runs one request at a time; at most 8 others wait up to `queue_wait_s` and then get 429, so the gateway tries elsewhere | CWE-400, CWE-770, NIST SC-5 |
| Error details leak | Callers see a fixed message. The head's sanitized status line goes to the log only | CWE-209, CWE-117 |
| Secrets readable by others | On POSIX, files are refused when the mode is group/other readable. On Windows they are refused when the DACL grants anyone but this account, SYSTEM or Administrators (the OpenSSH rule). This covers p2pshard's token and key files and the stages' seed. Trust files must not be writable by others | CWE-732, NIST AC-6 |
| Token forwarding | Registration never follows redirects, verifies TLS, and accepts a pinned CA | CWE-601, CWE-295 |
| Audit | The gateway logs every issued plan: job id, plan id, session id, model digest, peers and expiry | NIST AU-2, AU-12 |

The stages keep all their earlier controls: mTLS 1.3 with SPIFFE peer ids bound to the plan, signed frames, and deadlines. Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it
1. **Gateway.** Set `GATEWAY_PLAN_KEY_FILE`, then write the pipelines file ([format](../configuration/gateway-sharded-pipelines.md)) and set `GATEWAY_SHARDED_PIPELINES_FILE` to it. Get the plan key from `GET /v1/admin/plans/key`; its `trust_line` goes in both stages' trust files.
2. **Certificates and keys.** Each stage needs a certificate from the cluster CA with the URI SAN `spiffe://<domain>/peer/<id>`, plus an identity seed. Put the other stage's public key in each trust file ([stage-worker-files.md](../files/stage-worker-files.md)).
3. **Tail.** Start `p2p_stage_worker --layers SPLIT:N ...` on the tail machine ([command](../commands/p2p-stage-worker.md)).
4. **Head.** Write `p2pshard.json` ([configuration](../configuration/p2pshard.md)) and run `p2pshard check --config p2pshard.json`, then `p2pshard serve --config p2pshard.json`.
5. **Use it.** Ask the gateway for the model name from the pipelines file:
   ```
   curl -s https://gateway.example/api/chat -H "Authorization: Bearer $KEY" \
     -d '{"model":"qwen2.5:32b-split","messages":[{"role":"user","content":"Hello"}],"stream":false}'
   ```
To try the whole path on one machine, run [`scripts/split_session_e2e.py`](../commands/split-session-e2e.md).

**Stage engine (ADR-038 E5, 2026-12-07).** Each head runs one engine: the C++ stage (`p2p_stage_head`, default) or
NEXUS Engine (`nexus-runtime stage head`, set `head.engine` `nexus` in `p2pshard.json` or `p2pshard serve --engine
nexus`). Tails likewise run `p2p_stage_worker` or `nexus-runtime stage worker` with the same flags; any head works with
any tail. In the pipelines file, `engine` `auto` (default) prefers a NEXUS head only when the gateway's parity pass
list has the model, `cpp` / `nexus` allow only that engine, and `fallback_head_node` names a second head tried once
when the first fails before answering. The NEXUS stage is CPU-only for now.

### From the desktop app: two GPUs of this computer (split helper, added 2026-11-23)
The maintainer chose this on 2026-11-23: the desktop app's checkbox starts a native helper that uses this computer's GPUs. Docker on Windows cannot reach AMD GPUs, so the stages run outside the containers, next to the volunteer gateway:

```mermaid
flowchart LR
  A[Desktop app: Split model, Start] --> H[p2psplit run]
  H --> T[p2p_stage_worker, layers K..N, GPU T]
  H --> S[p2pshard, 127.0.0.1:11500 or docker0]
  G[gateway container + compose.split.yml] -- HTTPS host.docker.internal, HMAC + plan --> S
  S -- keeps running, one request at a time on stdin --> P[p2p_stage_head --mode serve, layers 0..K, GPU H]
  P -- mTLS --> T
```

1. In the app's setup form, tick **Split a big model across my GPUs** and pick the model file. You can also set the first layer on the second GPU (auto puts about 70 % on the first), the GPUs (default `0,1`) and the backend (default Vulkan). Then press **Set up**.
   - `setup.sh --split-model` runs [`p2psplit init`](../commands/p2psplit.md). It reads the layer count, hashes the file once, and writes `split/` (owner-only keys and seeds) and `split-gateway/` (the pipelines file and the helper's CA certificate).
   - It adds `compose.split.yml`, so the gateway gets its plan key and the pipelines file.
2. On the **Models** page, press **Start split model**. The app starts `p2psplit run`. The helper loads the tail on the second GPU, then registers the head node with the gateway. The panel shows the last log lines.
3. Ask the gateway for the model under the name the panel shows, for example `qwen2.5-32b-instruct-q4_k_m:split`.
4. **Stop split model**, or closing the app, stops both stages. On Windows a job object ends them even if the helper is killed. On Linux the kernel sends them SIGTERM.

Without the app, run `split-bin/p2psplit run --setup deploy/volunteer`. Build the four programs into `deploy/volunteer/split-bin/` first ([p2psplit.md](../commands/p2psplit.md), Build).

Security of this path:
- The helper's CA is name-constrained to `host.docker.internal`, `host.containers.internal`, loopback and the stages' trust domain, and its key is never stored. The gateway trusts it only through `SSL_CERT_DIR` in the overlay (CWE-295).
- Every key, seed and secret copy is owner-only. On Windows that means a protected DACL for this account, SYSTEM and Administrators (CWE-732).
- p2pshard listens on loopback (Docker Desktop) or the docker0 address (Linux), never on all addresses (NIST SC-7).
- The head node's name leads to this computer, a private address, which the gateway refuses for registered nodes by
  default. The overlay opens exactly this one `host:port` with `GATEWAY_NODE_PRIVATE_HOSTS`
  ([node-endpoint-guard.md](node-endpoint-guard.md), NIST AC-6).
- The gateway's plan key is fetched over HTTPS with the setup's CA pinned, and its gateway id must match `.env` (CWE-345).

## 5. Dependencies
No new third-party dependencies. The gateway, p2pshard and `p2psplit` use the Go standard library; `p2psplit` uses `golang.org/x/sys/windows` (already in the module) for its owner-only folder DACL and job object. p2pshard's Windows file check uses `golang.org/x/sys` v0.50.0, which is already a module dependency. The stages use OpenSSL 3.x or 4.x (system or MSYS2 package), libsodium, zstd, lz4 and llama.cpp at the versions pinned in `P2P-AI-Distributed/CPP/CMakeLists.txt`. No dependency version changed in this step. A live CVE lookup was not repeated for this change. Run `govulncheck ./...` in both Go modules and `osv-scanner` over the C++ lockfiles before a release.

## 6. Limitations and known risks
- **The head's GPU memory stays in use while p2pshard runs.** Since 2026-11-23 the head is resident by default (`head.mode` `resident`): its layers load once and every answer reuses them. Before, every answer reloaded them, which was about a minute per answer for 32B on the maintainer PC. The price is that both GPUs stay busy until Stop. `head.mode` `per_request` brings back the old behaviour when memory matters more than speed.
- **Streaming arrives in one chunk.** The head prints the answer at the end, so a streamed request gets the whole text in one chunk followed by the done line.
- **No tools, images, files or JSON formats.** These requests get 400; the head would silently drop them.
- **Greedy sampling only**, as in the stage runtime. `options.num_predict` can lower the operator's `max_new_tokens`, never raise it.
- **One head node per model and one run at a time.** Concurrent requests wait in p2pshard (`queue_wait_s`, 30 s by default) before they get 429 and the gateway's "busy" answer.
- **A stage can return wrong tokens.** The gateway notices broken text, and with `GATEWAY_SHARD_SAMPLE_SHARE` it repeats a share of the answers on other machines. Neither proves that an answer is right.
- **p2pshard on Windows** checks the secret file's DACL by path before reading it, not through one handle as the C++ stages do. The files are operator-owned, so the race needs local write access to them.
- The two-machine test (S4) is still to come. Tests so far ran both stages on one host.
- **Split helper:** the head node is reachable only from this computer. On a native Linux engine it listens on the docker0 address, so other containers on that bridge can connect too; every request still needs the gateway's HMAC signature and a fresh signed plan. Podman needs `--listen` set to an address its containers reach as `host.containers.internal`.
- **Split helper on Windows:** Stop kills the head node, so it cannot deregister. The gateway drops it after the heartbeat timeout.
- **NEXUS stage engine:** CPU only; its key files are checked with Unix modes only (on Windows it refuses to start
  until the DACL check lands in nexus-engine). The head node's NEXUS version is not reported yet, so `auto` trusts a
  parity entry for any engine version of the model.
- **Split helper:** the model's file and digest are fixed at `init`. After you replace the file, Set up again; until then both stages refuse to load it (fail closed).

## 7. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| Gateway does not start: `GATEWAY_SHARDED_PIPELINES_FILE needs GATEWAY_PLAN_KEY_FILE` | Set the plan key file |
| Gateway does not start: `pipelines[0]: ...` | The pipeline breaks a plan rule (layer tiling, peer ids, digest, `ttl_s` 30-3600). The message names the field |
| Client gets 503 `no node` for the split model | The head node is not registered or not online. Check the p2pshard log for `registered with the gateway` and check that the config's `name` equals `head_node` |
| p2pshard log: `request refused` `bad gateway signature` | `signing_key_file` does not hold the gateway's `GATEWAY_SIGNING_KEY` |
| p2pshard log: `head run failed` `exit_code 2` | The plan was refused or the config is wrong. The `detail` field has the head's own line, for example `plan refused [UntrustedSigner]` (the trust file lacks the gateway's `trust_line`) or `[NotAssigned]` (`head.peer_id` is not stage 0 of the pipeline) |
| p2pshard log: `exit_code 1` | Runtime problem: model load, connection to the tail, or session. Check that the tail is listening at `head.connect` |
| `must be accessible only by this account, SYSTEM and Administrators` (Windows) | Run the commands below the table. Since 2026-11-23 an OWNER RIGHTS entry counts as owner-only when you own the file (Python 3.13+ temporary folders use one) |
| Tail: `model file exceeds max_model_bytes` | The stages cap model files at 8 GiB by default. p2pshard, `p2psplit` and the e2e script pass `--max-model-bytes` with the file's size; give it yourself when you start a stage by hand |
| Split helper: `the gateway does not sign plans` | The gateway runs without `compose.split.yml`: Set up again with the checkbox ticked |
| Split helper: `the gateway on this computer is not this setup's gateway` | Another setup's gateway answers on the port. Stop it, or open the right setup folder |
| Split helper: the gateway answers 503 for the split model | The helper is not running or is still loading. See the Models page panel or `split/logs/` |

To make a file owner-only on Windows. Command Prompt:

```bat
icacls FILE /reset
icacls FILE /inheritance:r /grant:r "%USERNAME%:F"
icacls FILE
```

PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

```powershell
icacls FILE /reset
icacls FILE /inheritance:r /grant:r "${env:USERNAME}:F"
icacls FILE
```

The last command may list only your account. For a new secret, create the file empty, set the rights, then put the secret in: after `/reset` the file has the folder's entries until the second command.

## 8. Test evidence
- Three stages, a spare and f16 activations (2026-12-26, cloud CPU): 18 of 18 ([run](../../HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678/RUN.md)); two stages 11 of 11 ([run](../../HistoryTest/runs/2026-12-26_135344Z_split-sessions_bec0678/RUN.md)).
- ADR-038 E5 engine choice (2026-12-07, cloud): gateway Go suite ([run](../../HistoryTest/runs/2026-12-07_082119Z_gateway_6cf0685/RUN.md)), Go node
  suite ([run](../../HistoryTest/runs/2026-12-07_082358Z_node-go_6cf0685/RUN.md)), desktop core + typecheck ([run](../../HistoryTest/runs/2026-12-07_082454Z_desktop_6cf0685/RUN.md)),
  new split CA with every NEXUS/C++ pairing on qwen2.5 0.5B 8/8 ([run](../../HistoryTest/runs/2026-12-07_082510Z_split-nexus-interop_6cf0685/RUN.md)); desktop UI
  smoke fails on main too before the Split check ([run](../../HistoryTest/runs/2026-12-07_082511Z_desktop-ui-smoke_6cf0685/RUN.md)).
- Resident head (2026-11-23), cloud CPU: helper e2e 10/10 with answers in 0.4 s ([run](../../HistoryTest/runs/2026-11-23_082354Z_split-helper_4e1fb82/RUN.md)), gateway path 11/11 ([run](../../HistoryTest/runs/2026-11-23_082354Z_split-sessions_4e1fb82/RUN.md)), unit tests ([run](../../HistoryTest/runs/2026-11-23_082354Z_sharded_4e1fb82/RUN.md)). Maintainer PC, both GPUs: 32B second answer 1.2 s (was about 55 s), Docker Desktop helper path 7/7 for 0.5B and 32B ([run](../../HistoryTest/runs/2026-11-23_083000Z_split-sessions_0b11c66/RUN.md)).
- Cloud, Linux CPU, Qwen2.5-0.5B split 12:24, whole path through the real gateway: 11 of 11 checks passed. Gateway Go suite passed, p2pshard unit tests passed, `test_mtls` 317/0, ctest 19/19. Records: `HistoryTest/runs/` (see the "sharded" and "split-sessions" rows in [HistoryTest/README.md](../../HistoryTest/README.md)).
- Split helper (desktop path), cloud, native mode: 9 of 9 ([run](../../HistoryTest/runs/2026-11-23_065859Z_split-helper_73f55e5/RUN.md)); Go splitlocal and shard 24/24 ([run](../../HistoryTest/runs/2026-11-23_065901Z_split-helper_73f55e5/RUN.md)); C++ 326/0 and 19/19 with a clean Windows cross-build ([run](../../HistoryTest/runs/2026-11-23_065901Z_sharded_73f55e5/RUN.md)).
- Windows, the maintainer PC, both GPUs, at d6d61cd2: partial. The 0.5B path passed only with an OWNER RIGHTS workaround and the 32B model hit the 8 GiB cap; both fixed since ([run](../../HistoryTest/runs/2026-11-23_065913Z_split-sessions_d6d61cd/RUN.md)).
- Windows, the maintainer PC, at 1a085e5f: 0.5B split 12 and 32B split 46 each 11 of 11 through the gateway, no workaround. 32B: tail 5751 MiB on the RX 580, answers in about 55 s, of which about 53 s is the head reloading its 46 layers for each request ([run](../../HistoryTest/runs/2026-11-23_070000Z_split-sessions_1a085e5/RUN.md)).
- Windows, the maintainer PC, at ad50b30f, the desktop helper path in Docker Desktop: `setup.sh --split-model` and `split_helper_e2e.py compose`, 6 of 6 for 0.5B (answers 6.6 s and 2.1 s) and 6 of 6 for 32B (auto split 45:64, answers about 64 s) ([run](../../HistoryTest/runs/2026-11-23_073500Z_split-helper_ad50b30/RUN.md)).
