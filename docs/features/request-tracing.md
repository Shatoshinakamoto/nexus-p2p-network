# Request tracing (OpenTelemetry, opt-in)

## 1. Overview
The access log ([gateway-structured-logs.md](gateway-structured-logs.md)) says *what* happened to a request. A trace says *where its time went*: in the gateway, in each node it tried, waiting for an attached node to pick the job up, or in the model's load, prompt evaluation and generation. With tracing on, the Go gateway records one span tree per request and sends it to any OpenTelemetry backend (Jaeger, Grafana Tempo, the OpenTelemetry Collector, a hosted service) as OTLP/HTTP JSON.

It is **off by default**. A volunteer turns it on with the **Request tracing** checkbox in the desktop app (or `setup.sh --tracing`), which also starts a local trace viewer at `http://localhost:16686`. A gateway operator with their own collector sets `GATEWAY_TRACING=otlp` and `GATEWAY_TRACING_ENDPOINT` ([configuration/gateway-tracing.md](../configuration/gateway-tracing.md)).

Spans never hold prompts, answers, tool arguments, headers, keys or tokens (section 3).

Requested in the resolved-threads audit (2026-11-17, NEXT_TODO section 6 "OpenTelemetry trace IDs across web, gateway, node and Ollama").

## 2. How it works
```mermaid
flowchart LR
  c[Client or website] -->|HTTP, website: own traceparent| g[Go gateway]
  g -->|federation hub: fed_infer with traceparent| m[Member gateway: own trace, span link]
  g -->|node.attempt span, traceparent header| h[HTTP node or local Ollama]
  g -->|signed run_inference, no trace field| a[Attached node, any language]
  a -->|completed event with load, prompt_eval, eval durations| g
  g -->|OTLP/HTTP JSON, batches every 2 s| col[(Collector: Jaeger, Tempo, OTel Collector)]
  col --> ui[Trace viewer]
```

The span tree of one chat request:

| Span | Kind | From | To | Attributes |
|---|---|---|---|---|
| `gateway.request <route>` | server | the request reaches the gateway | the response (streams: the last byte) | `http.request.method`, `p2p.route`, `http.response.status_code`, `p2p.request_id`, `p2p.key_id`, `p2p.error_code`, `p2p.job_id`, `gen_ai.request.model`, `p2p.node.name`, `p2p.node.tier`, `p2p.node_attempts`, `p2p.ttft_ms` |
| `node.attempt` | client | one node is tried | its answer body is closed | `p2p.node.name`, `p2p.node.tier`, `p2p.node.transport` (`http`, `attached`, `federation`), `http.response.status_code`, `p2p.outcome` (`ok`, `busy`, `error`, `canceled`). Failover shows as sibling attempts |
| `node.ack_wait` | internal | attached node: the signed command is queued | the node acknowledges it | none |
| `node.generate` | internal | attached node: acknowledged | the completed event | `gen_ai.usage.output_tokens` |
| `backend.load`, `backend.prompt_eval`, `backend.eval` | internal | drawn backwards from the completed event from the node's reported durations | | `p2p.timing.source=node_reported` |
| `federation.request` | server | a federation member: the hub's `fed_infer` starts | its result is reported | `p2p.route=federation`, `p2p.request_id`, `gen_ai.request.model`, `p2p.job_id`, `p2p.outcome`, `p2p.error_code`; a span link to the hub's `node.attempt`. The member's own `node.attempt` spans are its children |

* Code: `P2P-AI-Gateways/Go/internal/gateway/tracing.go`; hooks in `server.go` (`handle`, `postNode`), `node_attach.go` (`dispatchOrigin`), `api_embeddings.go`, `logging.go` (the access log's `trace_id` field), `metrics.go`, `admin_ui.go` (settings catalog), `config.go`.
* **Nodes need no change.** All five node languages already send their backend timings in the completed event (NODE-SPEC 3.3), so the gateway draws the node's part of the trace itself. A volunteer's computer never needs access to the collector, and the signed command carries no trace field.
* HTTP-registered nodes, the local Ollama (`GATEWAY_OLLAMA_URL`) and embedding calls get a W3C `traceparent` header for the attempt, so a node that traces can join the same trace. An unsampled request sends a `traceparent` with the sampled flag off.
* Each access log line of a traced request carries `trace_id`, so an operator can go from a log line to its trace and back.
* The exporter keeps finished spans in a bounded buffer (4,096) and sends batches of up to 512 every 2 seconds (sooner when a batch is full). Requests never wait for it. On shutdown it sends what is left (at most about 5 s).
* Sampling follows OpenTelemetry's TraceIdRatioBased rule (`GATEWAY_TRACING_SAMPLE`); with `GATEWAY_TRACING_TRUST_PARENT=true` the parent's decision is kept.
* **Federation (2026-11-23).** A hub announces `trace_v1` in its hello answer; a member that sees it puts `trace_context: true` in its capacity record, and the hub then adds its `node.attempt` span's `traceparent` to each `fed_infer`. The member starts its own `federation.request` trace (new trace id, its own `GATEWAY_TRACING_SAMPLE`) and records the hub's span as an OTLP span link. Older hubs and members never see the new fields ([federation-member.md](federation-member.md) 2.2, 2.3).
* **Website (2026-11-23).** The web app's server sends a fresh `traceparent` (CSPRNG ids, sampled by `WEB_TRACING_SAMPLE`) with each chat completion and shows `trace <id>` in the job's logs. A gateway with `GATEWAY_TRACING_TRUST_PARENT=true` records the request under that id ([web-env.md](../configuration/web-env.md)).
* **Viewer bound (2026-11-23).** The volunteer viewer runs with `deploy/volunteer/tracing/jaeger.yaml` instead of Jaeger's built-in configuration: at most `TRACES_MAX_TRACES` traces in memory (default 20000), and only OTLP/HTTP (4318) and the viewer (16686) listening; Jaeger's Zipkin, Jaeger-protocol and gRPC receivers, remote sampling, zPages, expvar, self-metrics and AI/MCP endpoints are off.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Prompts, answers or credentials reach the trace backend (often a third party) | Attributes can only be set with keys from a fixed allow-list (`spanAttrAllow`); values are ones the access log already writes. No bodies, headers, query strings, raw paths (they can hold workspace or file names) or client IPs. Status messages are never set (node error texts are untrusted free text). Tests send a request with the admin key, a user key, the enrollment token, the signing key, a marker prompt and a marker answer through a fake collector and a real Jaeger and search the exported bytes. | CWE-532, CWE-359, CWE-200, NIST AU-9 |
| A client picks trace ids, forces sampling or attaches its requests to someone else's trace | The client's `traceparent` is ignored by default. `GATEWAY_TRACING_TRUST_PARENT=true` is for a gateway behind the operator's own front end; the header is then parsed strictly (version `00`, 55 characters, lower-case hex, non-zero ids). | CWE-20, NIST AU-10 |
| Header injection toward nodes | Only the gateway's own trace context, formatted from binary ids, is sent | CWE-113 |
| A node draws misleading spans | Node durations pass `nodeTiming` (whole numbers in [0, 2^53-1]) and are clamped inside the window the gateway measured (acknowledgement to completion) | CWE-20 |
| Collector slow or down: memory grows, requests slow down | Bounded buffer; spans beyond it are dropped and counted (`p2p_gateway_trace_spans_dropped_total`); export runs in the background with a 10 s timeout and a 64 KiB bounded read; sampling bounds the volume | CWE-400, CWE-770, NIST SC-5 |
| Spans or the collector's credential sent in clear over the internet | `https` with Go's certificate verification (TLS 1.2+); plain `http` only to loopback, a private or link-local address, or a single-label name (a Compose service on the same host) | CWE-319, NIST SC-8 |
| The exporter is redirected somewhere else | Redirects are never followed; URLs with user info, a query or a fragment are refused | CWE-918, CWE-601 |
| Collector credential leaks | `GATEWAY_TRACING_HEADERS` is a secret setting (accepts `_FILE`), never logged, never echoed in a config error; header names must be HTTP tokens, values printable ASCII; `Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding` and `traceparent` cannot be overridden | CWE-532, CWE-113, CWE-522 |
| A federation hub picks a member's trace ids, forces it to sample, or writes into its traces | The member never continues the hub's context: it starts its own trace with its own sampling and keeps the hub's ids only as a span link; `traceparent` in `fed_infer` is parsed strictly and a bad one refuses the command; the hub sends it only to members that announced `trace_context` | CWE-345, CWE-400, CWE-20 |
| The viewer runs out of memory or exposes debug endpoints | `max_traces` bound (`TRACES_MAX_TRACES`, oldest dropped first) and only two listeners, from the overlay's own configuration file mounted read-only; the e2e check asserts both | CWE-770, CWE-215, NIST SC-5, CM-7 |
| Website trace ids guessed or injected | CSPRNG ids, a header built only from them (no browser value copied) | CWE-330, CWE-113 |
| Predictable ids | Trace and span ids from `crypto/rand` | CWE-330 |
| Trace viewer exposed | The volunteer overlay publishes the viewer on 127.0.0.1 only, keeps the OTLP port on an internal network with only the gateway, and runs Jaeger non-root with no capabilities, a read-only root and limits | CIS Docker 5.3, 5.12, 5.13, 5.25, 5.28; NIST SC-7, AC-6 |
| Supply chain | Jaeger pinned by multi-arch digest; the gateway adds no dependency (Go standard library) | SLSA, NIST SP 800-161 |

Spans do contain API key ids, model names, node names and job ids. They are not secrets but are operational data: restrict who can read the trace backend and set its retention (NIST AU-9, AU-11). Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it
**Volunteer (desktop app or setup.sh, roles both and gateway):**
1. Tick **Request tracing** under Extras in the desktop app, or run `deploy/volunteer/setup.sh --tracing` (with your other options).
2. Use the network as usual, then open `http://localhost:16686`, pick the service `p2p-ai-gateway` and **Find Traces**.
3. A slow answer shows which part was slow: `node.ack_wait` (the node took long to pick the job up), `backend.load` (the model was loading), `backend.eval` (generation itself), or several `node.attempt` spans (failover).
4. Traces are kept in memory (at most `TRACES_MAX_TRACES`, default 20000, in `deploy/volunteer/.env`) and are gone when the viewer restarts.

**Federation:** nothing to set. When both the hub and a member trace, the member's `federation.request` trace links to the hub's `node.attempt` (Jaeger shows the link as a reference). Point both gateways at the same collector to follow a request across them.

**Website:** the web app always sends its `traceparent`. To have the gateway use it, set `GATEWAY_TRACING_TRUST_PARENT=true` on a gateway that clients reach only through the web app, then search the viewer for the id shown as `trace …` in the job's logs.

**Gateway operator with a collector (deploy/gateway or root `docker-compose.yml`):**
```bash
# .env
GATEWAY_TRACING=otlp
GATEWAY_TRACING_ENDPOINT=https://otlp.example.org      # /v1/traces is added
GATEWAY_TRACING_SAMPLE=0.1                              # one request in ten
# a hosted backend's credential, as a Compose secret file (never in .env):
# GATEWAY_TRACING_HEADERS_FILE=/run/secrets/otlp_headers   (file content: Authorization=Bearer <token>)
```
Or set the same keys on the desktop app's **Gateway settings** page (the headers secret excepted) or in the gateway's admin settings.

Find a request's trace from a log line: `docker compose logs --no-log-prefix gateway | jq -r 'select(.msg=="request" and .status>=500) | .trace_id'`, then search that id in the viewer.

Check it end to end: `python3 scripts/tracing_e2e.py` ([command](../commands/tracing-e2e.md)).

## 5. Dependencies
| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library | Go 1.26 (module) | the whole exporter (`net/http`, `encoding/json`, `crypto/rand`) | no new package; `govulncheck` on the gateway module, see Test evidence |
| `jaegertracing/jaeger` | 2.23.0, `sha256:3823829974ccfc2485d2e48b165579091f32295022ae80ca49704e2f4834116e` | local trace viewer of the volunteer overlay and the e2e check | image released 2026-11-05; see the security log entry of 2026-11-17 for the lookup made |

The OpenTelemetry Go SDK was deliberately not added: the OTLP/HTTP JSON encoding is a stable part of OTLP 1.x, and writing the few fields used here keeps the gateway at three direct dependencies (CLAUDE.md section 2).

## 6. Limitations and known risks
* Go gateway only. The Python, TypeScript and Rust gateways do not trace yet.
* Federation (2026-11-23): the hub's `node.attempt` (transport `federation`) and the member gateway's own `federation.request` trace are two traces joined by a span link, not one tree. That is on purpose: a member never lets a hub pick its trace ids or force its sampling. The two traces show together only when both gateways export to the same backend.
* The website (2026-11-23) sends a fresh `traceparent` with each chat completion and shows the trace id in the job's logs; the gateway records it only with `GATEWAY_TRACING_TRUST_PARENT=true`. Set that only when clients reach the gateway through the web app alone, because any client can then send its own `traceparent`. The website itself records no spans (no exporter in the web app).
* Replica relay (`GATEWAY_REPLICA_RELAY`): a job relayed to another replica's node shows a `node.attempt` with transport `relay` on the caller. With `GATEWAY_RELAY_TRACE_JOIN=on` (2026-12-12, PRC-B-41) the home replica's `relay.serve` span and its `node.ack_wait` / `node.generate` / `backend.*` spans join the same trace under that attempt (the parent travels inside the relay's HMAC; the caller's sampling decision is kept). Off by default.
* Spans drawn from node-reported durations are only as honest as the node; they are clamped to the measured window but could still be wrong inside it (they are labelled `p2p.timing.source=node_reported`).
* Plain HTTP is accepted for any single-label host name; on a Compose network that is the intended case, but a single-label name resolved through a search domain could leave the host. Use `https` for anything not on the same Docker network.
* The local Jaeger keeps at most `TRACES_MAX_TRACES` traces (default 20000, oldest dropped first) in memory inside its 512 MB container limit (2026-11-23, `deploy/volunteer/tracing/jaeger.yaml`). Traces with very many spans use more memory each; if the viewer still restarts, lower `TRACES_MAX_TRACES` or `GATEWAY_TRACING_SAMPLE`. Traces are gone when the viewer restarts.
* The exporter drops a batch the collector refuses (no retry), and counts it.

## 7. Troubleshooting
| Symptom | Cause | Fix |
|---|---|---|
| `configuration error: GATEWAY_TRACING=otlp requires GATEWAY_TRACING_ENDPOINT` | endpoint missing | set it |
| `GATEWAY_TRACING_ENDPOINT needs https unless the collector is on this host or a private network` | plain http to a public host | use https, or a private address |
| Log line `trace export failed ... collector unreachable` | collector down or wrong address | check the URL and that the collector listens on OTLP/HTTP (port 4318), not gRPC (4317) |
| `collector answered 404` | the endpoint path is wrong | give the base URL (`http://jaeger:4318`); `/v1/traces` is added |
| No traces, no errors | `GATEWAY_TRACING_SAMPLE=0`, or the viewer was restarted | raise the sample; traces of the local viewer live in memory |
| `p2p_gateway_trace_spans_dropped_total` rising | collector too slow or refusing | lower the sample or scale the collector |

## 8. Test evidence
* 2026-11-23 follow-ups (federation trace links, website traceparent, viewer bound), on the PC: run 1 [fail](../../HistoryTest/runs/2026-11-23_050728Z_security_2f057d8/RUN.md) (a new test checked a Go-typed record instead of a JSON-decoded one, and two Windows faults in `tracing_e2e.py`; all test-harness faults), run 2 [pass](../../HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md): 28 federation and tracing tests, and `tracing_e2e.py` 16 of 16 with the overlay's configuration (listeners and the trace bound checked). Web unit tests 156 of 156 and the full Go module (apart from that one test) passed in run 1.
* Gateway: `go vet`, the full Go gateway suite (4 packages ok) and the 15 tracing tests passed: [run](../../HistoryTest/runs/2026-11-17_085503Z_tracing_25c2313/RUN.md). Its verdict is fail only because its last step, a pinned old `govulncheck`, could not load a Go 1.26 module (test-setup fault, see its NOTES.md); the scan with the current release found no vulnerabilities: [run](../../HistoryTest/runs/2026-11-17_085725Z_tracing_25c2313/RUN.md).
* After a data-race fix in the exporter's start (found with `go test -race` while looking into the PC's `local-ci/test-all` failure): tracing tests 30 times with `-race` and the full gateway module passed: [run](../../HistoryTest/runs/2026-11-17_124915Z_tracing_644074c/RUN.md).
* Real Jaeger 2.23.0, a streamed and a non-streamed chat and a refused request, 14 of 14 checks, no prompt, answer or secret in any span: [run](../../HistoryTest/runs/2026-11-17_085728Z_tracing_25c2313/RUN.md).
* Volunteer `--tracing` (32 setup and options tests), `volunteer_options.py check` (39 options, 0 problems), compose hardening 45 of 45 for the overlay and the root stack, desktop core `cargo test` all passed: [run](../../HistoryTest/runs/2026-11-17_085734Z_tracing_25c2313/RUN.md).
