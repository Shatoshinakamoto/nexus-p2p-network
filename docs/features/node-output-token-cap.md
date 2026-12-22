# Nodes: output-token cap (`max_output_tokens`)

## 1. Overview

Every node now limits how many tokens one `run_inference` job may generate. Before this change the gateway's
`options.max_tokens` went to Ollama as `num_predict` only when it was a non-zero number. Without it, Ollama
generates until the model stops on its own. A value of `-1`, `0` or `1e15`, a string, or no value at all could
therefore keep a supplier's GPU busy for as long as the model kept going. The gateway fuzz tests found this.

The fix lives in the node, because the node owns the hardware. Gateways can't be relied on to enforce a supplier's
limits: there are several gateway implementations, and a public node may attach to a gateway its owner doesn't run.

| Language | Function | Config field |
|---|---|---|
| Python | `p2pnode.executor.output_token_limit` | `cfg["max_output_tokens"]` |
| TypeScript | `outputTokenLimit` (`src/executor.ts`) | `cfg.max_output_tokens` |
| Go | `OutputTokenLimit` (`internal/node/output_limit.go`) | `Config.MaxOutputTokens` |
| Rust | `executor::output_token_limit` | `Config::max_output_tokens` |
| C++ | `p2p::output_token_limit` (`src/executor.cpp`) | `Config::max_output_tokens` |

The rule is NODE-SPEC section 7 ("Output-token cap"). The shared conformance vectors are in `spec/vectors.json`
under the key `max_tokens` (17 cases), and every language's tests run them.

## 2. How it works

```mermaid
flowchart LR
  G["gateway run_inference<br/>options.max_tokens"] --> V{"output_token_limit"}
  V -- "absent or null" --> L["limit = max_output_tokens"]
  V -- "whole number >= 1" --> M["min(value, max_output_tokens)"]
  V -- "anything else" --> E["error invalid_argument<br/>Ollama never called"]
  L --> O["Ollama num_predict"]
  M --> O
  O --> S["stream: stop reading<br/>after that many tokens"]
```

1. The executor first prepares the prompt (decompression and size caps, as before). Then it works out the token limit:

   | `options.max_tokens` | Result |
   |---|---|
   | absent or `null` (or no `options` at all) | `max_output_tokens` |
   | a whole number ≥ 1 (`5.0` counts as 5) | `min(value, max_output_tokens)` |
   | `0`, negative, fractional, string, boolean, array or object | `invalid_argument` |

   An `options` value that isn't an object is also `invalid_argument`.
2. The limit is always sent to Ollama as `num_predict`, even when the gateway sent nothing.
3. While streaming, the executor counts the token chunks. If it reaches the limit before Ollama reports `done`, it
   flushes the pending tokens, stops reading and closes the HTTP response. This covers a backend that ignores
   `num_predict`. The job still ends with `completed`, and `tokens` equals the limit.

Config `max_output_tokens` is a whole number from 1 to 1,048,576 (default 4096). Anything else stops the node at
start with exit code 2 (bad config).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| One job holds the GPU indefinitely (`-1`, `0`, huge value, or nothing sent) | Node-side cap, always sent as `num_predict` | CWE-770, CWE-400; NIST SP 800-53 SC-6 (resource availability) |
| The backend ignores `num_predict` | The stream is cut at the cap and the connection closed | CWE-770 |
| Type confusion (`true`, `"100"`, `5.5`, `1e30`) | Strict whole-number check; values above the limit are clamped after comparing as floats, so nothing overflows | CWE-1287, CWE-190 |
| A config typo lifts or disables the cap | `max_output_tokens` must be a whole number in 1..1,048,576, else the node refuses to start | CWE-20 |
| Error text leaks internals | Only fixed messages such as `options.max_tokens must be a whole number` are returned | OWASP ASVS V7.4 |

The cap works together with the existing admission limits (`rate_limit_per_min`, `max_concurrent_jobs`) and prompt
limits (`max_prompt_bytes`, `max_decompressed_bytes`). Together they bound both what a job sends to the GPU and how
long it can use it. Following these references does not by itself make the project compliant; that needs a formal
assessment.

## 4. How to use it

Nothing is needed for the default of 4096 tokens per job. To change it, set the key in `node.json`:

```json
{
  "node_name": "my-node",
  "gateway_url": "https://gateway.example.org",
  "gateway_id": "gw-1",
  "gateway_public_key_hex": "<64 hex characters from the gateway operator>",
  "max_output_tokens": 2048
}
```

Clients keep sending `max_tokens` through the gateway's OpenAI-compatible API as before. A request for more than
the node allows is cut to the node's limit; it is not refused.

The Python Tkinter GUI (`gui/worker_gui.py`) shows the field. The Node Manager dashboard doesn't edit it yet; set it
in `node.json` there.

## 5. Dependencies

None added or changed. Every implementation uses only its language's standard library and the JSON library each
node already used.

## 6. Limitations and known risks

- Tokens are counted as streamed chunks. Ollama sends one token per chunk today. A backend that batched several
  tokens per chunk could go past the limit by up to one chunk's worth before the stream is cut.
- The cap bounds output length, not time. A slow model can still take a long time to produce 4096 tokens. Lower
  `max_output_tokens` on slow hardware.
- In the Go, Rust and C++ nodes, `"max_output_tokens": null` keeps the default (their config readers treat null as
  "not set"). The Python and TypeScript nodes refuse it. Either way the cap stays in force. (Corrected 2026-11-08: this
  line said only Go kept the default.)
- Gateways still compute their own budgets (`num_predict` or 512) for agent loops. Those budgets don't change; the
  node's cap is the outer bound.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Node exits at start: `max_output_tokens must be a whole number from 1 to 1048576` | A string, boolean, fraction, 0 or out-of-range value in `node.json` | Use a plain number such as `4096` |
| Job fails with `invalid_argument`: `options.max_tokens must be ...` | The client or gateway sent `max_tokens` as 0, a negative number, a fraction or a string | Send a whole number ≥ 1, or leave it out |
| Answers stop early | The node's `max_output_tokens` is lower than the client asked for | Raise `max_output_tokens` on the node, within what the hardware can serve |
