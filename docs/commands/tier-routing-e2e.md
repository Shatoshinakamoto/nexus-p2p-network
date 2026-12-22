# scripts/tier_routing_e2e.py

Live end-to-end check of tier routing with real nodes and a real model. Added 2026-11-21 as the port of the removed
`scripts/e2e_tiers.py` / `e2e-tiers.ps1`, which needed NodeBridge's made-up hardware profiles and request log (removed
with the other gateways in ADR-031).

It builds the Go gateway and the Go node from the checkout (shared code in `scripts/selftrain_e2e.py`), then starts on
loopback:

* the gateway;
* three Go nodes attached over the node port, named `edge-node`, `mid-node` and `apex-node`, whose `hardware` config
  claims no GPU, a 16 GB GPU and an 80 GB GPU, so the gateway puts them in the `edge`, `mid` and `apex` clusters;
* one HTTP-registered node of kind `distributed` (`dist-node`, the kind a P2P-AI-Distributed coordinator registers
  with), kept online by heartbeats every 5 s;
* one audit proxy per node in the script, between the node and the real Ollama. Each forwards every request unchanged
  and records only metadata (message count, characters, `num_ctx`, whether the gateway's lower-tier or notes markers
  are in the request, SHA-256 of the last user message).

```mermaid
flowchart LR
  T[script] -->|chat| G[Go gateway]
  G -->|node port| E[edge-node] & M[mid-node] & A[apex-node]
  G -->|HTTP| D[dist-node proxy]
  E & M & A -->|audit proxy| O[(real Ollama)]
  D --> O
```

Checks (20, plus 1 reported but not counted):

| Area | What is checked | Evidence |
|---|---|---|
| Topology | edge, mid and apex each have an online node; the distributed cluster has one; every Go node reports the model | `GET /v1/status` |
| Climb (`X-P2P-Mode: climb`) | a small prompt is served by `edge` and only the edge node calls its model; the nodes' activity lists agree (+1, +0, +0); the entry is metadata only | `/v1/jobs/{id}`, proxies, `GET /activity` (NODE-SPEC 9.1) |
| Tiered (`X-P2P-Mode: tiered`, `/api/chat`) | edge and mid each run a notes stage with a compressed copy (fewer characters and messages); apex runs the final stage with the notes, the full conversation plus one notes message, the original last question verbatim and `num_ctx` 8192; each node's activity list shows one run; the answer holds a codeword that only the full original prompt has | `/v1/jobs/{id}`, proxies, `/activity` |
| Distributed (`X-P2P-Cluster: distributed`) | routed to `dist-node` only; no Go node ran it | `/v1/jobs/{id}`, proxies, `/activity` |
| Usage | the gateway metered the requests | `GET /v1/admin/usage` |
| Not counted | wire compression: node-port commands carry the messages in the signed JSON as they are, so `bytes_sent` equals `bytes_raw`; gzip applies to HTTP nodes only | `/v1/jobs/{id}` |

The tiered request uses the Ollama-compatible `/api/chat` route because `num_ctx` is an Ollama option; the OpenAI
route has no context setting, and with Ollama's default context the 62-message conversation loses the codeword at
its start (found while porting: the first runs answered "SECRET" and "CODEWORD").

## Usage

```
python3 scripts/tier_routing_e2e.py [--ollama-url http://127.0.0.1:11434] [--model granite4:3b] [--keep] [--web [--chromium FILE]]
```

| Flag | Default | Allowed | What it does | Security |
|---|---|---|---|---|
| `--ollama-url` | `http://127.0.0.1:11434` | `http://<loopback>:<port>` only | The real Ollama every node uses (through its proxy). | Loopback allow-list (CWE-918): prompts stay on this machine. |
| `--model` | `granite4:3b` | a model already pulled into that Ollama | The model of every request; the script loads it with `keep_alive -1`. | none |
| `--web` | off | flag | After the API checks, run the web app's live Playwright suite (`P2P-AI-Web/TypeScript/tests/live`, 3 tests: admin view of the 4 clusters, a browser chat with progress and compression stats, the OpenAI and Ollama APIs with a client tool call and caps) against this stack. The gateway issues the app a `web-service` key (5 M tokens a month); with the default per-user keys the app issues each user its own. Needs `npm ci && npx next build` in that folder first. | Keys reach Playwright and the app through the environment only, never argv or output (CWE-214). |
| `--chromium` | none | a file | With `--web`: a Chromium binary for Playwright (`PW_CHROMIUM_PATH` in `playwright.config.ts`), for machines whose browser revision differs from the project's Playwright. | Give it a browser you trust; nothing is downloaded. |
| `--keep` | off | flag | Keep the work folder (logs, node configs) and print its path. | The folder holds the run's generated keys and tokens; delete it after reading the logs. |

Needs: the Go toolchain and a running Ollama with the model. In a cloud container without one:

```
docker run -d --name e2e-ollama --network host -e OLLAMA_HOST=127.0.0.1:11434 ollama/ollama:0.12.6
docker exec e2e-ollama ollama pull granite4:3b
python3 scripts/history_test.py run --area e2e-tiers --kind e2e --machine cloud -- python3 scripts/tier_routing_e2e.py
```

Behind an HTTPS proxy with its own CA, mount the CA bundle at `/etc/ssl/certs/ca-certificates.crt` (read-only) and pass
`HTTPS_PROXY`; never turn TLS verification off.

Exit codes: 0 every check passed, 1 a check failed, 2 a setup error (no Go, no Ollama or model, a build or start
failure). Output: `PASS:` / `FAIL:` / `SKIP:` lines and a summary line `tier-routing-e2e (<model>): N passed, N failed,
N skipped`. Environment variables read: none (children get an environment built from scratch).

## Security

* Loopback only, ephemeral ports. The admin key, enroll token and signing key are generated per run with a CSPRNG,
  kept in a 0700 temp folder and never printed (CWE-532, CWE-798).
* The audit proxies never store or print prompt or answer text, only counts and a hash (CWE-532, CWE-200). They read
  at most 64 MiB of a request body (CWE-400).
* Children start from an environment built from scratch (CWE-526), argument lists only (CWE-78), and every child and
  proxy is stopped in a `finally` block.
* The hardware profiles are claims in each node's own config; the gateway believes them because approval is off in
  this test. With `GATEWAY_NODE_REQUIRE_APPROVAL` an operator's approval caps what a node may claim.

## Limitations

* One machine plays all four tiers, so it checks routing and stage content, not real GPU speed or memory.
* The distributed cluster is a stand-in HTTP node served by one Ollama, not a sharded P2P-AI-Distributed run.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Exit 2 "has no granite4:3b" | `ollama pull granite4:3b` (or pass `--model`). |
| `topology` fails | Run with `--keep` and read `gateway.log` and `<tier>-node.log` in the work folder. |
| Tiered answer without the codeword | Check that the `num_ctx` check passed; a small model can still miss it, so rerun once before treating it as a regression. |

## Test evidence

* 2026-11-21, cloud, with `--web`: 22 passed, 0 failed, 1 skipped, web suite 3 of 3 ([run](../../HistoryTest/runs/2026-11-21_175543Z_e2e-tiers_b40fcbf/RUN.md)). Porting found the live suite's usage check still expected the shared `web-service` key; with per-user keys (the default) it now checks the user's own key.
* 2026-11-21, cloud, Ollama 0.12.6 CPU, granite4:3b: 20 passed, 0 failed, 1 skipped ([run](../../HistoryTest/runs/2026-11-21_173741Z_e2e-tiers_14344f0/RUN.md)).
