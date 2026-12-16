# Gateway-supervised head driver (PRC-B-21, PRC-C-07; live-route bridge PRC-G-04)

Status: built 2026-12-12, off by default (`GATEWAY_HEAD_DRIVER=on`). Code: `P2P-AI-Gateways/Go/internal/gateway/head_driver.go`.

## 1. Overview
The C++ head driver (`p2p_stage_head --mode serve`, [command page](../commands/p2p-stage-head.md)) runs the first stage of a
split model, but nothing started it from the gateway or sent it a chat chosen by routing. With this feature the gateway
launches and supervises the head as a child process, and a chat whose model has an **approved signed plan** is served by
it, one fresh plan per request (plans are single use). Models without an approved plan route as before.

## 2. How it works
```mermaid
flowchart LR
  A[admin: POST /v1/admin/plans] -->|plan_b64| B[POST /v1/admin/head-driver/plans]
  B -->|verify, pool| P[(approved plans per model)]
  C[chat request] --> I[Gateway.infer: key, trust, slots]
  I -->|model has plans| H[headDriver.serve]
  P --> H
  H -->|P2PHEAD1 RUN over stdin| S[p2p_stage_head child]
  S -->|OK/ERR on stdout| H
  I -->|no plans| R[normal routing]
```
1. The admin signs a plan (`POST /v1/admin/plans`, or `/auto`) and posts its `plan_b64` (and optional `trust`) to
   `POST /v1/admin/head-driver/plans`. The gateway decodes it canonically and verifies signature, gateway id, two stages
   and validity window before pooling it (max 16 models, 64 plans each).
2. A chat (non-streaming, plain text, system/user/assistant turns) for such a model takes one unused plan, re-verified
   at use, and sends it with the ChatML prompt to the child. The child starts lazily on the first request.
3. **Live-route bridge (PRC-G-04):** a model in `GATEWAY_SHARDED_PIPELINES_FILE` without an approved head-driver plan is
   not a head-driver request — `serveChat` (`head_driver.go`) only claims the models whose plans were approved into the
   in-process pool. A pipeline model falls through to the normal route (`Gateway.infer` -> `plan()` -> `pipelineHeads`),
   which plans it onto its configured head node and signs a fresh single-use plan per attempt
   (`postNodeOnce` -> `planForRequest`, the `X-P2P-Plan` header, `sharded_pipelines.go`). So the sharded stage path is
   live in the gateway's ordinary chat route, not just the opt-in side route. `serveChat` returns `false` when
   `GATEWAY_HEAD_DRIVER` is off, so the two paths never both answer a request.
3. A crash restarts the child on the next request, at most `MAX_RESTARTS` times in a row; then the driver answers 503
   `head_driver_unavailable` until the cool-down passes. A successful answer resets the count.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| Command injection / binary swap | exec without shell; argv fixed by the operator; binary absolute, exactly in `ALLOW`, regular non-symlink file, not group/world writable, re-checked at each start; empty child environment | CWE-78, CWE-59, CWE-367, CWE-526; NIST CM-7 |
| Unsigned, tampered, foreign or expired plan | canonical decode, Ed25519 check against this gateway's plan key, gateway id, `validate()`, window; at approval and again at use | CWE-347, CWE-294; NIST SC-13 |
| Lower-level plan serving a higher-level request | plan keeps its trust level (journal record wins over the admin's claim; default public); mismatch gives 403 `plan_trust_mismatch`, plan not consumed | CWE-284; NIST AC-4 |
| Replay | each plan id used once here; head and tail enforce it too | CWE-294 |
| Crash loop / hung head | bounded restarts + cool-down; per-request deadline kills the child; one request at a time | CWE-400 |
| Log injection / leakage | head error text is ASCII-filtered, logged only, never returned; prompts/answers never logged | CWE-117, CWE-209, CWE-532 |
| Unauthorised approval | admin key only; 404 when off | NIST AC-3, AC-6 |

## 4. How to use it
```sh
export GATEWAY_PLAN_KEY_FILE=/var/lib/p2p/plan.key
export GATEWAY_HEAD_DRIVER=on
export GATEWAY_HEAD_DRIVER_BIN=/opt/p2p/bin/p2p_stage_head
export GATEWAY_HEAD_DRIVER_ALLOW=/opt/p2p/bin/p2p_stage_head
export GATEWAY_HEAD_DRIVER_ARGS='["--mode","serve","--prompt-format","chatml","--cert","...","--key","...","--trust","...","--trusted-gateway","gw-1","--peer-id","head-1","--model","...","--model-sha256","..."]'
curl -s -H "Authorization: Bearer $ADMIN" -d '{"model":{...},"stages":[...]}' $GW/v1/admin/plans | jq -r .plan_b64 > plan.b64
curl -s -H "Authorization: Bearer $ADMIN" -d "{\"plan_b64\":\"$(cat plan.b64)\",\"trust\":\"trusted\"}" $GW/v1/admin/head-driver/plans
```
Then `POST /v1/chat/completions` with `"model"` equal to the plan's model name. Answer carries `served_model_engine: distributed`.

## 5. Dependencies
Go standard library only; no CVE lookup applies. The child is the repo's own `p2p_stage_head`.

## 6. Limitations and known risks
- Plans must be approved ahead of time and are single use: the pool runs dry unless an operator or script keeps adding plans (automatic per-request signing for a head process is not built; sharded_pipelines.go does it for head nodes).
- Streaming, tools, attachments are refused with 400 `unsupported_for_distributed`. One request at a time.
- The pool is in memory; a gateway restart needs plans approved again.
- A plan consumed when the restart cap refuses the request is lost (fail closed).
- Run with a real model on ONE host (two containers, CPU) on 2026-12-12, 19/19 (PRC-C-11b, run `2026-12-12_225256Z_head-driver_089816a` in the PC pass archive). A two-machine run is still open (PRC-A-07, PRC-E-15).
- The context window is the head's `--n-ctx` (default 512). A request whose prompt plus `max_tokens` does not fit gets 400 `context_length_exceeded` naming that number (read from `GATEWAY_HEAD_DRIVER_ARGS`); raise `--n-ctx` on the head AND the tail worker together.

## 7. Troubleshooting
`context_length_exceeded`: shorten the prompt, lower `max_tokens`, or raise `--n-ctx` on both stages. `head_driver_error`: the head refused for another reason; the gateway log line `head driver refused a request` has the head's detail. `head_driver_crashed`: run the argv by hand and read the head's stderr (discarded by the gateway). `plan_unsigned`: the plan was signed by another key or altered. `plan_expired`: sign a new one (ttl up to 3600 s). `plan_trust_mismatch`: re-approve a plan placed at the needed level. Start refused: check ALLOW, file mode and that `GATEWAY_PLAN_KEY_FILE` is set.

## 8. Test evidence
`go test ./internal/gateway -run 'TestHeadDriver|TestHeadHelper'` (fake head-driver helper process; see roadmap B page). HistoryTest run: not archived by this change (recorder not run). PC real-model run: `2026-12-12_225256Z_head-driver_089816a` (19/19). Context-limit answer: `TestHeadDriverContextFullIs400`.
