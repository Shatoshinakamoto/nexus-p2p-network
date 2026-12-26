# Turn inspector, token savings, memory and add-to-answer for the chat app (design, ADR-061)

Status: **accepted** (2026-12-07; C1-C3 answered by the maintainer, section 9). NI1 with the C1 B admin list and NI3 (C3 B memory store) **built** 2026-12-07: [nexus-receipts-chat-memory.md](nexus-receipts-chat-memory.md); NI2 (chat app) is in the private master repository. It is the gateway part of the private master's chat
frontend phase PRV-23i (plan items X1 memory, X3 add to the answer, X4 turn inspector, X5 token savings, X6
embeddings, X7 session memory). The maintainer asked on 2026-12-07 to support it after scheduled prompts (ADR-059).
Building starts after the maintainer answers the choices in section 9.

## 1. Overview

NEXUS Engine answers carry receipts: `x-nexus-*` headers that say how the prompt was packed, how many tokens were
saved, which execution mode ran and how long it took. The Go node already reads the three token-ledger headers
(`x-nexus-original-tokens`, `x-nexus-packed-tokens`, `x-nexus-tokens-saved`) and reports them in the completed event
as `nexus_tokens`; the gateway only counts them in metrics. The chat app cannot show any of it per answer.

What this design adds:

* **X5 token savings:** per answer and per month, from the numbers the node already sends.
* **X4 turn inspector:** a small allow-listed receipt per answer (engine, execution and runtime mode, quality tier,
  prefix hash, elapsed time, packed and original tokens), owner-only.
* **X3 add to the answer:** the gateway already relays mid-prompt injection to NEXUS nodes (ADR-039 M9,
  `routing_inject.go`); the chat app gets a button for it, with a restart fallback for Ollama nodes.
* **X1 and X7 memory:** memories the person can see, edit and delete, used as context in later chats (X1), and a
  per-chat summary memory (X7).
* **X6 embeddings:** the app uses the existing `POST /v1/embeddings` for semantic search over memories.

## 2. How it works

### 2.1 Receipts (X4, X5)

* Node: besides the three token headers, read an allow-list of NEXUS response headers as bounded values:
  `x-nexus-execution-mode` and `x-nexus-runtime-mode` (closed word lists), `x-nexus-quality-tier` (closed list),
  `x-nexus-prefix-hash` (64 hex), `x-nexus-elapsed-ms` (whole number), `x-nexus-vision-images-deduped` (whole
  number). Anything else, or a value that does not fit, is dropped. Reported in the completed event as
  `nexus_receipt` (the node removes any field of that name from backend chunks first, like `nexus_tokens`).
* Gateway: validates the receipt again, keeps it on the job record, adds `nexus: {original, packed, saved,
  receipt}` to `job.pub()` for the job's own key (C1), adds it to the stream's `: p2p` comment, and keeps a
  per-key monthly `nexus_tokens_saved` in `/v1/usage`.
* Not available yet: routed ToolCards, Airlock artifacts and failure-memory hits have no NEXUS headers today; they
  are listed as later NEXUS work, not guessed.

### 2.2 Add to the answer (X3)

* NEXUS nodes: the app sends the request with `nexus_inject: true`; while it streams, **Add to the answer** posts to
  the existing relay with `when: now|after_answer` and `as: user|context`.
* Ollama nodes (no native injection): the app stops the stream and sends a continuation turn with the added text
  (C2 option A); the inspector marks it as `restart`.

### 2.3 Memory (X1, X7)

* C3 option A (recommended): memories live in the browser's encrypted vault (slot `memories`, 200 entries of 1 KiB),
  shown in a Memory view where each can be edited or deleted; **Remember this** on an answer or a selection adds
  one; a chat can turn memory off. Before a turn, the app picks up to 8 matching memories (embeddings through
  `POST /v1/embeddings` when the gateway offers them, plain word match otherwise) and puts them in the system
  message, labelled as the person's saved notes.
* X7: a per-chat summary (2 KiB) the app refreshes after long chats, kept with the chat in the vault.
* No gateway storage for memories in this option; option B would add a sealed per-key store (like ADR-059 S2) for
  people who use several browsers.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node forging receipts or savings | Allow-listed headers, closed word lists, bounded numbers, checked on the node and again on the gateway; chunk fields of the same name removed | CWE-20, CWE-345 |
| Receipts identifying nodes | No node id, address or proxy session id; the prefix hash is a hash of the packed prefix only | CWE-200 |
| Seeing another key's receipts | Job records are owner-only (existing job checks) | CWE-639 |
| Injected text posing as the system | Relay keeps `as` to user or context; content 1-32 KiB; existing signed command and per-upstream session keys | OWASP LLM01, CWE-639 |
| Memories leaking | Stored only in the encrypted vault (option A); sent only with the person's own turns, labelled as notes; off per chat | NIST SC-28, CWE-359 |
| Memory text steering the model | Labelled as the person's notes, capped, fenced like attachments | OWASP LLM01 |

Formal compliance needs an assessment.

## 4. How to use it (when built)

Nothing to configure on the gateway for receipts and savings beyond NEXUS nodes; memory is on in the app's
Environment panel.

## 5. Dependencies

Go standard library only (node and gateway); no new browser libraries.

## 6. Limitations and known risks

* Receipts are what the node's NEXUS proxy reports; a volunteer node can still lie within the allowed ranges. They
  are shown as reported, not as proof.
* Memories in the browser do not follow the person to another browser (option A).

## 7. Phases

| Phase | What | Repo |
|---|---|---|
| NI1 | Node receipt allow-list, gateway job `nexus` field, stream comment, monthly saved tokens | P2P-AI |
| NI2 | Chat app inspector, savings view, Add to the answer, Memory view, per-chat summary (PRV-23i) | The private master repository |
| NI3 | (option C3 B) sealed per-key memory store on the gateway | P2P-AI |

## 8. Troubleshooting (planned messages)

* No receipt shown: the answer came from an Ollama node, or the NEXUS proxy sent no receipt headers.
* "Add to the answer" restarts the answer: the node has no native injection (Ollama); this is expected.

## 9. Choices (all answered 2026-12-07)

* **C1 who sees receipts:** ANSWERED ("A but include support for B"): the job's own key by default; an admin view of
  receipts in the dashboard (allow-listed fields, never prompt or answer text) as an operator option
  (`GATEWAY_NEXUS_RECEIPTS_ADMIN=on`).
* **C2 add to the answer on Ollama nodes:** ANSWERED ("A but include support for B"): stop and continue with a new
  turn on every node by default; a chat setting shows the button only when a NEXUS node is answering.
* **C3 where memories live:** ANSWERED ("A but include support for B"): the browser's encrypted vault by default; an
  optional sealed per-key memory store on the gateway (`GATEWAY_CHAT_MEMORY=on`, AES-256-GCM, its own key file) so
  memories follow the person to other browsers, switched on per person in the app.

## 10. Sources

* NEXUS proxy headers: `crates/nexus-proxy/src/server.rs` (exposed headers list) in nexus-engine.
* Node: `P2P-AI-Nodes/Go/internal/node/nexus_backend.go` (`nexusTelemetry`), `nexus_inject.go`.
* Gateway: `routing_inject.go`, `node_attach.go` (`nexus_tokens`).

## 11. Test evidence

None yet (docs only).
