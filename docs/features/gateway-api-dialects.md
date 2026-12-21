# Gateway API dialects: Anthropic Messages and OpenAI Responses (EXPERIMENTAL)

## 1. Overview

Before this change the Go gateway spoke two chat dialects: OpenAI Chat Completions (`/v1/chat/completions`,
`/v1/completions`) and Ollama (`/api/chat`, `/api/generate`). Agents that speak anything else could not use the
network without a separate proxy in front of it. Two client families matter most:

| Dialect | Route | Who speaks it |
|---|---|---|
| Anthropic Messages | `POST /v1/messages`, `POST /v1/messages/count_tokens` | Claude Code, the Anthropic SDKs, LiteLLM, LocalAI and other Messages clients |
| OpenAI Responses | `POST /v1/responses` | Codex CLI (since February 2026 it speaks only this dialect), newer OpenAI SDK clients |

Added 2026-12-12 as build batch B2 of the tool-integrations plan
(`/mnt/project-files/brainstorm-tool-triage/pass-2/pass-2-perspectives-and-plan.md`, section 4.1). Both dialects are on
by default and can be turned off with `GATEWAY_API_DIALECTS` (section 4.3). They are marked EXPERIMENTAL until they
have run against the real clients on a PC (section 6).

Code: `P2P-AI-Gateways/Go/internal/gateway/api_dialects.go` (routes, request translation, settings check) and
`api_dialects_out.go` (answers and streams).

## 2. How it works

```mermaid
flowchart LR
    A[Anthropic client] -- POST /v1/messages --> T1[messagesToChat]
    R[Responses client] -- POST /v1/responses --> T2[responsesToChat]
    T1 --> P[parseOpenAI: the chat route's own parser and validators]
    T2 --> P
    P --> I[infer: same auth, limits, routing, metering]
    I --> N[(node)]
    N --> F[formatDialect / dialect stream writer]
    F -- Messages JSON or events --> A
    F -- Responses JSON or events --> R
```

1. **Auth first.** `routeDialects` checks the key (`Authorization: Bearer` or `x-api-key`, the same keys as every
   route) and the key's rate limit before it reads the body. Account tokens need the `chat` scope, as on
   `/v1/chat/completions`.
2. **Translate.** The body is turned into an OpenAI Chat Completions body:

   | Anthropic Messages | becomes |
   |---|---|
   | `system` (string or text blocks), `role: "system"` entries inside `messages` | system messages (an empty entry adds nothing) |
   | `text` blocks | message text |
   | assistant `tool_use` blocks | `tool_calls` on the assistant message |
   | user `tool_result` blocks (`is_error` adds `Error: `) | `tool` messages, placed before the user's own text |
   | `thinking` / `redacted_thinking` blocks | dropped (the model's own earlier reasoning) |
   | custom `tools` (`input_schema`) | function tools (`parameters`) |
   | server tools (`type` other than `custom`: web search, code execution, advisor ...) | left out, counted in `X-P2P-Tools-Dropped` |
   | `tool_choice` `none` | no tools sent; `auto`, `any`, `tool` accepted (see section 6) |
   | `max_tokens`, `temperature`, `top_p`, `top_k`, `stop_sequences` (at most 4), `stream` | the same options |
   | `thinking.type` `enabled` / `adaptive` / `disabled` | `think` true / true / false |
   | `metadata`, `service_tier`, `context_management`, `output_config`, `cache_control`, other new fields | ignored |

   | OpenAI Responses | becomes |
   |---|---|
   | `instructions`; `developer` and `system` messages | system messages |
   | `input` string, or `message` items with `input_text` / `output_text` parts | messages |
   | `function_call` items | `tool_calls` on one assistant message per turn |
   | `function_call_output` items | `tool` messages |
   | `reasoning` items | dropped |
   | `function` tools (flat form) | function tools |
   | built-in tools (`web_search`, `file_search`, `code_interpreter`, `computer_use`, `mcp`, `local_shell`, `custom`, `image_generation` ...) | left out, counted in `X-P2P-Tools-Dropped` |
   | `max_output_tokens`, `temperature`, `top_p`, `stream` | the same options |
   | `text.format` (`text`, `json_object`, `json_schema`) | `response_format` (bounded as on the chat route) |
   | `reasoning.effort` `none` / any other level | `think` false / true |
   | `store`, `include`, `parallel_tool_calls`, `prompt_cache_key`, `metadata`, `user`, `truncation`, `text.verbosity`, other fields | ignored |

3. **Same chat path.** The translated body goes through `parseOpenAI` (message roles, tool names, sizes, sampling
   ranges, structured-output bounds) and `infer`: routing, trust levels, model allow-lists, output-token cap,
   metering and usage records are exactly those of `/v1/chat/completions`.
4. **Answer in the client's dialect.** Non-streaming answers are one JSON body. Streams are server-sent events with
   `event:` names:
   - Messages: `message_start`, `ping`, then per block `content_block_start` / `content_block_delta`
     (`text_delta`, `thinking_delta`, `input_json_delta`) / `content_block_stop`, then `message_delta` (stop reason,
     exact token counts, `served_model_engine`) and `message_stop`. A failure after the stream started is an `error`
     event.
   - Responses: `response.created`, `response.in_progress`, `response.output_item.added`,
     `response.content_part.added`, `response.output_text.delta` ..., `response.output_text.done`,
     `response.content_part.done`, `response.output_item.done`, function calls as
     `response.function_call_arguments.delta` / `.done`, then `response.completed` (or `response.incomplete` when
     the output-token limit cut the answer). Every event has a `sequence_number`. A failure after the stream started
     is an `error` event.
   - Tool calls arrive whole at the end, as on the chat route. Reasoning is a `thinking` block (Messages) or a
     `reasoning` item with `reasoning_text` content (Responses, sent as one complete item before the message).
5. **Errors.** `/v1/messages` errors use the Anthropic shape `{"type":"error","error":{"type":...,"message":...}}`
   with the type its SDKs switch on (`invalid_request_error`, `authentication_error`, `permission_error`,
   `not_found_error`, `request_too_large`, `rate_limit_error`, `overloaded_error`, `api_error`). `/v1/responses`
   errors use the OpenAI shape of the chat route.
6. **`count_tokens`** returns `{"input_tokens": n}` from the gateway's own estimate (about 4 characters per token,
   the rule it meters with). It never reaches a node.
7. **Usage and `cached_tokens` (NR-9).** A Responses object's `usage.input_tokens_details.cached_tokens` is the
   serving node's real prefix-cache hit count: the gateway reads `prompt_cache_hit_tokens` from the node's final
   response (emitted by the NEXUS native runtime), range-checks it and clamps it to `input_tokens`. A node that
   does not report it — upstream Ollama, or the distributed head-driver path — yields `0`, an honest "none / not
   measured", never a fabricated figure. `output_tokens_details.reasoning_tokens` stays `0` (not yet measured).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A second door that skips auth or limits | The dialect routes call `g.auth` and `g.enforce` before reading the body, then the chat route's own `parseOpenAI` and `infer`; nothing in `api_dialects.go` routes, meters or authorizes on its own. Tests check 401, rate limits and the model allow-list on both routes. | NIST AC-3, CWE-285, CWE-770 |
| Malformed or hostile request bodies | Body size cap (`GATEWAY_MAX_BODY_BYTES`), tool list bounded at 128 before translation (dropped declarations count), every block/item/part type matched against an allow-list, then the chat validators (roles, tool-name pattern, tool size, sampling ranges, schema depth/size). | CWE-20, CWE-400, CWE-770, OWASP API4 |
| The gateway acting for a caller (SSRF, remote code) | Request fields that ask for server-side resources are refused: Anthropic `mcp_servers` and `container`. Server/built-in tool declarations are left out and never shown to the model; the gateway never runs one. Image, document, file and audio content is refused, so no URL in a request is ever fetched. | CWE-918, CWE-94, OWASP API7 |
| Silent data loss | Content the gateway cannot pass on (images, documents, files) is refused with 400, not dropped. Only declarations and the model's own earlier reasoning are left out; dropped declarations are counted in `X-P2P-Tools-Dropped` (a number only). | CWE-20 |
| Reading another key's stored answers | The gateway stores no responses. `previous_response_id`, `conversation` and `background` are refused and every Responses object says `"store": false`, so there is no response id to look up. | OWASP API1 (BOLA), CWE-639 |
| Log or UI injection through error text | Error messages echo only type names that match `^[a-z0-9_.-]{1,48}$`; anything else becomes `(unnamed)`. A test sends a type holding markup and a newline. | CWE-117, CWE-79 |
| Event injection from a node's answer | Every event is written with `encoding/json`, so newlines in model output cannot start a new SSE event. | CWE-74, CWE-116 |
| Revealing which node served an answer | Answers carry `served_model_engine` (engine kind only), never a node id; ids (`msg_`, `toolu_`, `resp_`, `fc_`, `call_`, `rs_`) are fresh random values from `crypto/rand`. | CWE-200 |
| Model calls to tools the client never declared | Filtered by `FilterToolCalls` as on the chat route (tests check an undeclared call never reaches the client). | CWE-285 |
| Internal errors leaking | Mid-stream failures send the gateway's fixed error text only. | CWE-209 |
| A typo silently changing exposure | `GATEWAY_API_DIALECTS` is allow-listed at start-up; an unknown value, or `none` mixed with a dialect, stops the start. | NIST CM-6 |

Writing code to these standards does not by itself make the gateway compliant with them; a formal assessment would.

## 4. How to use it

### 4.1 Claude Code

Set the gateway as the base URL and a gateway API key as the bearer token, and tell Claude Code which gateway model
to use for each of its model slots (its built-in names are Claude model ids, which the network does not serve):

```bash
export ANTHROPIC_BASE_URL=https://gateway.example.net      # no /v1: Claude Code adds /v1/messages
export ANTHROPIC_AUTH_TOKEN="$(cat ~/.config/p2p-ai/gateway-key)"   # a gateway API key; never commit it
export ANTHROPIC_MODEL=qwen2.5-coder:7b                    # a model the gateway's /v1/models lists for your key
export ANTHROPIC_DEFAULT_SONNET_MODEL=qwen2.5-coder:7b
export ANTHROPIC_DEFAULT_OPUS_MODEL=qwen2.5-coder:7b
export ANTHROPIC_DEFAULT_HAIKU_MODEL=qwen2.5-coder:7b      # background tasks such as session titles
export CLAUDE_CODE_ATTRIBUTION_HEADER=0                    # keeps a per-conversation fingerprint out of the prompt (prefix cache)
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1          # optional: no update checks or telemetry outside the gateway
claude
```

Check the connection first with one request (the same one Claude Code's own guide uses):

```bash
curl -sS -X POST "$ANTHROPIC_BASE_URL/v1/messages" \
  -H "Authorization: Bearer $ANTHROPIC_AUTH_TOKEN" -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -d '{"model": "qwen2.5-coder:7b", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}'
```

A JSON body starting with `{"id":"msg_` means the key and the route work. Claude Code's model discovery
(`CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`) keeps only ids containing `claude` or `anthropic`, so the network's
models do not appear in its `/model` picker; use the variables above.

### 4.2 Codex CLI and the OpenAI SDK

Codex CLI, `~/.codex/config.toml`:

```toml
model = "qwen2.5-coder:7b"
model_provider = "p2p"

[model_providers.p2p]
name = "P2P-AI gateway"
base_url = "https://gateway.example.net/v1"
env_key = "P2P_AI_GATEWAY_KEY"   # the variable that holds a gateway API key; Codex sends it as a bearer token
wire_api = "responses"
```

OpenAI Python SDK:

```python
from openai import OpenAI
client = OpenAI(base_url="https://gateway.example.net/v1", api_key=os.environ["P2P_AI_GATEWAY_KEY"])
r = client.responses.create(model="qwen2.5-coder:7b", input="Write a haiku about routers.")
print(r.output_text)
```

Anthropic Python SDK:

```python
import anthropic
client = anthropic.Anthropic(base_url="https://gateway.example.net", api_key=os.environ["P2P_AI_GATEWAY_KEY"])
m = client.messages.create(model="qwen2.5-coder:7b", max_tokens=256, messages=[{"role": "user", "content": "hi"}])
print(m.content[0].text)
```

### 4.3 Setting: `GATEWAY_API_DIALECTS`

| Name | Type | Default | Allowed values | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `GATEWAY_API_DIALECTS` | comma list | `anthropic,responses` | `anthropic`, `responses`, or `none` alone | no | Which extra dialects the gateway serves. A dialect not listed answers 404 on its routes. | The dialects add no capability: same keys, limits and caps as `/v1/chat/completions`. Set `none` to keep the API surface minimal when no client needs them (NIST CM-7). |

Set it in the gateway's environment or in `deploy/volunteer/gateway-settings.env`
([configuration/gateway-settings-env.md](../configuration/gateway-settings-env.md)); the admin GUI's settings list
shows it in the network group. An invalid value stops the gateway at start-up with
`GATEWAY_API_DIALECTS must list anthropic and/or responses, or be none`.

## 5. Dependencies

No new runtime dependency: Go standard library only.

Test-only (not shipped, not in any image or lockfile): the conformance check
`P2P-AI-Gateways/Go/internal/gateway/testdata/dialects/sdk_check.py` uses the official SDKs `anthropic` 2.20.0 and
`openai` 3.68.0, installed into a scratch virtual environment on 2026-12-12 (`pip install anthropic openai`, latest at
that time). They run only against the in-process test gateway on 127.0.0.1.

## 6. Limitations and known risks

- **Not yet run against the real clients.** The conformance checks use the official SDKs and recorded request shapes;
  Claude Code and Codex CLI themselves have not been run against a gateway yet (a PC step). Until then the feature is
  EXPERIMENTAL.
- **`tool_choice` `any` / `tool` (Messages) and `required` / a named function (Responses) cannot be forced** on the
  node's model; they are accepted and act like `auto`, as on the chat route.
- **No images, documents, files or audio** in either dialect (refused with 400).
- **Server and built-in tools are not available** (web search, code execution, MCP connectors, local shell ...):
  declarations are left out and counted in `X-P2P-Tools-Dropped`. A client that relies on one gets answers without it.
- **No stored state**: no `previous_response_id`, conversations or background responses. Send the whole
  conversation each time (Codex does, with `store: false`).
- **`count_tokens` is an estimate** (about 4 characters per token), not the node model's tokenizer.
- **Reasoning**: no signatures on `thinking` blocks (local models do not sign; the gateway drops thinking blocks it
  receives back). In a Responses stream, reasoning that arrives after the answer text has started is not sent.
- **`stop_reason` `stop_sequence`** is never reported; a stop string ends the answer with `end_turn`.
- **Before the first token** the client sees no bytes (headers are sent with the first token, so a failure can still
  be a proper HTTP status). A slow CPU prefill of a long prompt can reach a client's request timeout; Claude Code
  sets its own with `API_TIMEOUT_MS`.
- **Claude Code's tool list** is large; very long tool definitions above 32 KiB each, or more than 128 tools, are
  refused by the chat route's limits.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `404 not found` on `/v1/messages` or `/v1/responses` | `GATEWAY_API_DIALECTS` does not list that dialect | Add it (`anthropic,responses`) and restart the gateway |
| `401` with `authentication_error` | Wrong key, or the client sends it in a header the gateway does not read | The gateway reads `Authorization: Bearer` and `x-api-key`; in Claude Code use `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY` |
| `404 model not found` / `not_found_error` | The client asks for a model name the network does not serve (for example a Claude model id), or the key's allow-list excludes it | Set `ANTHROPIC_MODEL` and the `ANTHROPIC_DEFAULT_*_MODEL` variables (Claude Code) or `model` (Codex) to a name from `GET /v1/models` |
| `400 max_tokens is required` | A Messages request without `max_tokens` | Send `max_tokens`, as the Anthropic API requires |
| `400 content block type image is not supported by this gateway` | Images, documents and files are not passed on | Send text only |
| `400 previous_response_id is not supported` | The client relies on server-side state | Send the whole conversation in `input` (`store: false`) |
| `X-P2P-Tools-Dropped: N` on an answer | The request declared N server or built-in tools | Expected; those tools are not available on this network |
| `GATEWAY_API_DIALECTS must list anthropic and/or responses, or be none` at start | A typo, or `none` combined with a dialect | Fix the value |

## 8. Test evidence

- Go tests `P2P-AI-Gateways/Go/internal/gateway/api_dialects_test.go` (11 tests: translation, non-streaming and
  streaming answers event by event, tool use, reasoning, refusals, dropped declarations, sanitised errors, auth and
  allow-list parity, the setting) and `api_dialects_sdk_test.go` (the official SDKs; skipped unless
  `P2P_DIALECT_SDK_PYTHON` is set; [commands/dialect-sdk-check.md](../commands/dialect-sdk-check.md)).
- [runs/2026-12-12_141416Z_gateway_8bb311c](../../HistoryTest/runs/2026-12-12_141416Z_gateway_8bb311c) — every Go
  gateway package at commit `8bb311c`, including the 11 dialect tests. **pass** (11 of 11 packages with tests ok).
- [runs/2026-12-12_141707Z_gateway-dialects_8bb311c](../../HistoryTest/runs/2026-12-12_141707Z_gateway-dialects_8bb311c)
  — the official `anthropic` 2.20.0 and `openai` 3.68.0 SDKs against two in-process gateways. **pass** (25 of 25
  checks).
- Not yet run: Claude Code and Codex CLI themselves against a gateway (PC step, section 6).
