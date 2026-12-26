# Chat answer options: sampling pass-through, Think, structured output, engine on the job

Status: **built** (2026-12-07, for the private master's chat frontend phase PRV-23b). Go gateway and Go node.

## 1. Overview

Four small additions so a chat client can control and explain an answer:

1. **Sampling options reach the model.** `top_p`, `top_k`, `seed` and `stop` were accepted and checked by the gateway
   but dropped twice on the way (the gateway's signed `run_inference` command carried only `max_tokens`, `temperature`
   and `context_tokens`, and the Go node passed only temperature and context size to Ollama). Both now pass them on.
2. **Think.** `think: true|false` (Ollama's name) or `reasoning_effort` (OpenAI's name: `none` = off; `minimal`,
   `low`, `medium`, `high` = on) asks a thinking model to show or skip its reasoning. The reasoning comes back apart
   from the answer: `reasoning_content` for OpenAI clients (stream deltas and the full message), `message.thinking`
   for Ollama clients.
3. **Structured output.** OpenAI `response_format`: `text`, `json_object` (any JSON object) or `json_schema` (the
   answer must match the schema). It becomes the node's `format`, which Ollama enforces.
4. **Engine on the job.** `GET /v1/jobs/{id}` now includes `engine` (`ollama`, `nexus-proxy` or empty) next to tier,
   trust and model, so a client can say how a reply was served. Which node served it stays admin-only.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant N as Go node
  participant O as Ollama
  C->>G: POST /v1/chat/completions {top_p, seed, stop, reasoning_effort, response_format}
  G->>G: checkOptions, parseThink, parseResponseFormat (400 on bad values)
  G->>N: signed run_inference {options{top_p,top_k,seed,stop}, think, format}
  N->>N: samplingOptions re-checks, chatFormat bounds format
  N->>O: /api/chat {options, think, format}
  O-->>N: chunks with message.thinking and message.content
  N-->>G: token events: {token:"", reasoning:"..."} and {token:"..."}
  G-->>C: delta.reasoning_content, then delta.content
```

| File | Change |
|---|---|
| `P2P-AI-Gateways/Go/internal/gateway/response_format.go` | `parseResponseFormat`, `parseThink` |
| `P2P-AI-Gateways/Go/internal/gateway/server.go` | `Canon.Think`; parse in `parseOpenAI` / `parseOllama`; `nodeBody` sends `think`; `streamOut.chunk` and `formatFull` return reasoning; `job.pub` adds `engine` |
| `P2P-AI-Gateways/Go/internal/gateway/node_attach.go` | sampling options and `think` in the run command; `collect` reads `reasoning` (capped, not hashed); `chatChunk` sets `message.thinking` |
| `P2P-AI-Nodes/Go/internal/node/ollama.go` | `samplingOptions`; `think` to `/api/chat` |
| `P2P-AI-Nodes/Go/internal/node/executor.go`, `executor_sender.go` | `message.thinking` sent as reasoning token events, never mixed with answer text |
| `P2P-AI-Nodes/spec/NODE-SPEC.md` | section 3 `run_inference` fields; section 3.3 `reasoning` |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Out-of-range or wrong-type options | Gateway `checkOptions` (400); the node re-checks each value and leaves out anything else | CWE-20 |
| A schema built to make grammar compilation expensive | Object root, at most 16 KiB encoded and 8 levels, at the gateway (400) and again at the node (dropped) | CWE-400, CWE-770 |
| Reasoning used to break the answer integrity check | Reasoning is never part of `result_sha256` / `result_gzip_b64`; answer events are checked as before; an event never carries both | CWE-354, NIST SI-7 |
| Unbounded reasoning | At most 2 MiB per job at the gateway (more is dropped, the answer is kept); reasoning counts toward the node's output-token cap | CWE-770 |
| Node identity disclosure | The job record adds only the engine kind; node names stay in the admin-only `schedule` | CWE-200 |
| Format as privilege | A schema only shapes the answer; it grants no tool, route or permission | NIST AC-6 |

Decision change (recorded in SECURITY-LOG): `Canon.Format` was gateway-only. It may now also come from a client's
`response_format`, bounded as above. Formal compliance needs an assessment.

## 4. How to use it

```sh
curl -sS "$GW/v1/chat/completions" -H "Authorization: Bearer $P2P_API_KEY" -H 'Content-Type: application/json' -d '{
  "model": "qwen3:4b", "messages": [{"role": "user", "content": "List three primes as JSON"}],
  "top_p": 0.9, "seed": 7, "stop": ["END"], "reasoning_effort": "low",
  "response_format": {"type": "json_schema", "json_schema": {"name": "primes",
    "schema": {"type": "object", "properties": {"primes": {"type": "array", "items": {"type": "integer"}}}}}}}'
```

The answer's `choices[0].message.reasoning_content` holds the reasoning when the model produced any. Stream with
`"stream": true, "stream_options": {"include_usage": true}` to get `delta.reasoning_content` pieces and a final usage
chunk. `GET /v1/jobs/{id}` (the id is in the stream's `: p2p {"job": ...}` comment) shows tier, trust, model and engine.

## 5. Dependencies

None added. Go standard library only.

## 6. Limitations and known risks

- `think: true` on a model without thinking makes Ollama refuse the request; the node reports an inference error and
  the gateway tries other nodes, then answers 503. Send `think` only for thinking models (the model's capabilities
  include `thinking` in `/api/show`).
- Nodes in other languages (deprecated, ADR-034) and vendored node copies ignore the new fields until re-synced.
- Ollama has no effort levels; `low`, `medium` and `high` all mean "on".

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| 400 `response_format schema is too large or too deep` | Keep the schema under 16 KiB and 8 levels |
| 400 `think must be true or false` | Send a JSON boolean, not a string |
| 503 with `think: true` | The model cannot think; turn Think off |
| `seed` has no effect | The node is older than 2026-12-07 or not a Go node |

## 8. Test evidence

- [Go gateway suite, 8/8 packages ok](../../HistoryTest/runs/2026-12-07_082421Z_gateway-answer-options_9c14b6f/RUN.md)
- [Go node vet + suite, 13/13 packages ok](../../HistoryTest/runs/2026-12-07_082640Z_node-go-answer-options_9c14b6f/RUN.md)
- [Go gateway suite after merging main, 8/8 packages ok](../../HistoryTest/runs/2026-12-07_083121Z_gateway-answer-options_14137dd/RUN.md)
