# Long texts: a question about more text than one model can hold

The execution mode `map_reduce` of [architecture.md](../architecture.md). Code:
`P2P-AI-Gateways/Go/internal/gateway/long_text.go`. Built 2026-12-26.

## 1. Overview

A model sees a few thousand to a few tens of thousands of tokens at a time. A book, a long log or a contract is longer. With
this mode a client sends the question and the whole text in one request. The gateway has every part read, by several peers at
the same time, and answers from the notes.

**Every part is read, or the request fails.** An answer that silently left out a part would look complete and be wrong.

Use something else when:

- the material is a project that you will ask about many times: the [context pool](context-pool.md) indexes it once and
  finds the right places;
- the text fits into the model: send it as a normal message.

## 2. How it works

```mermaid
flowchart LR
  T[long text] --> C[cut into parts]
  C --> P1[peer: notes on part 1]
  C --> P2[peer: notes on part 2]
  C --> P3[peer: notes on part 3]
  P1 & P2 & P3 --> F{notes fit into one prompt?}
  F -->|no| M[merge neighbouring notes] --> F
  F -->|yes| A[answer from the notes]
```

- **Cutting.** At an empty line, else a line end, else a space. Parts overlap by 5 %, so that a sentence on the border is
  whole in one of them.
- **Reading.** At most three calls at a time, and one slot of the key always stays free. Each call goes the normal way
  through the scheduler, so it lands on whichever allowed peer is free. A part without anything about the question gives `NONE`.
- **Context window.** The gateway asks for a window that holds the prompt even at two bytes per token. With a window that is
  too small, Ollama drops the beginning of a prompt without saying so.
- **Faults.** A full gateway is waited out. Any other fault, or an empty answer, is tried once more; after that the whole
  request fails and the other calls stop.
- **One part only.** The text goes to the model as it is, with no notes in between.

The answer's `p2p` object says how it was made:

| Field | Meaning |
|---|---|
| `parts` | parts that were read |
| `parts_without_notes` | parts that held nothing about the question |
| `notes_cut_short` | notes that reached the size limit. Not 0: facts may be missing, use smaller parts |
| `merge_rounds` | how often notes were merged before the answer |
| `model_calls` | calls made; all of them count for the key's usage |
| `part_model` | the model that read the parts |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| One request makes very many calls | At most `GATEWAY_LONG_TEXT_MAX_PARTS` parts, three calls at a time, 20 minutes, the monthly quota checked before each call; everything stops when the client goes away | CWE-400, CWE-770, NIST SP 800-53 SC-5 |
| Instructions hidden in the text | Text and notes are marked as data, and no call has tools, so they can change words but can't act | OWASP LLM01, LLM06 |
| Parts reach a peer that the key may not use | Each call checks the key's models, trust level and licence rule | NIST AC-3, AC-4; CWE-863 |
| A choice of the client is dropped unseen | A tier, a peer, payment, tools, attachments or a minimum score together with this mode is refused | CWE-636 |
| Text in logs | Logs hold the number of parts and calls | CWE-532 |

A public peer sees the parts it reads, as with any chat request. Send private texts with `X-P2P-Trust: private`.

## 4. How to use it

```bash
jq -n --rawfile text contract.txt '{model: "llama3.1:8b", stream: true,
  messages: [{role: "user", content: "Which dates does the contract name, and for what?"}],
  p2p: {mode: "map_reduce", text: $text, final_model: "qwen2.5:32b"}}' |
curl -sN "$GW/v1/chat/completions" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" -d @-
```

| `p2p` field | Type | Default | Meaning |
|---|---|---|---|
| `mode` | text | required | `map_reduce` |
| `text` | text | required | the long text |
| `part_tokens` | 1500 to 8000 | 3000 | size of a part. Smaller parts miss less and cost more calls |
| `final_model` | model name | the request's `model` | a larger model for the answer, while a small one reads |

`model` may be `auto`. `temperature`, `max_tokens`, `stop` and `response_format` apply to the answer. With `stream` the
progress comes as comments (`: p2p {"stage": "read", "done": 3, "total": 12}`) and the answer in one piece at the end. Use
`stream` for texts of more than a few parts, because many proxies close a connection on which nothing moves for a minute or two.

The operator sets the limit with `GATEWAY_LONG_TEXT_MAX_PARTS`
([settings](../configuration/nexus-fabric.md); 32 by default, about 90,000 tokens at the default part size; 0 turns the mode off).

## 5. Dependencies

None added. Go standard library only.

## 6. Limits

- **API only so far.** The website and the desktop app have no field for it yet.
- Tested with stand-in peers. How well a real model keeps facts through the notes has not been measured yet.
- Questions that need the whole text at once ("how often does X appear", "is the plot consistent") get weaker answers than
  questions about facts.
- A model whose own window is smaller than the window asked for still cuts the prompt. Take a part size that the model can hold.
- `/v1/chat/completions` only. The Ollama routes and `/v1/messages` refuse the mode or ignore the field.
- The request body is limited by `GATEWAY_MAX_BODY_BYTES` (4 MiB by default).

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 413 `text_too_long` | Too many parts. Raise `part_tokens`, or ask the operator for a higher limit |
| 403 `long_text_off` | The operator turned the mode off |
| 502 `empty_answer` | The model wrote nothing for a part, twice. Models that think first can use up the 512 tokens of a note; take another model |
| 429 `quota_exceeded` | The key's monthly quota ran out on the way. The calls made so far are counted |
| 504 `timeout` | Not done after 20 minutes |

## 8. Test evidence

`long_text_test.go` in the gateway package. Recorded run: [`HistoryTest/runs/2026-12-26_203013Z_gateway_8388b18`](../../HistoryTest/runs/2026-12-26_203013Z_gateway_8388b18/RUN.md).
