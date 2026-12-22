# Web app: project instructions on the OpenAI- and Ollama-compatible APIs

## Overview
A web **project** groups chats and holds shared settings: instructions (a system prompt), temperature and maximum
output tokens. Until 2026-11-08 they applied only to the web chat. Now any client of the web app's OpenAI- and
Ollama-compatible APIs can use them too: it names the project, and its instructions and defaults apply to the call.
Usage is attributed to the project. (Requirement R-030.)

## How it works
| Route | How to name the project |
|---|---|
| `POST /api/v1/chat/completions` (OpenAI) | `X-P2P-Project: <project id>` header, or `"p2p_project": "<id>"` in the body |
| `POST /api/chat` (Ollama) | same header, or `"p2p_project"` in the body (for clients that cannot add headers) |
| `POST /api/generate` (Ollama) | same header or body field |
| `POST /api/ui/chat` (web chat) | `projectId` in the body, as before |

`src/lib/projects.ts`:
* `resolveProject(req, userId, bodyValue)` reads the header and the body field, checks the id format (UUID), and loads
  the project **only if the caller owns it**. No project named: no change.
* `applyProject(project, input)`:
  1. The project's instructions (if not empty) become the **first** message, as a system message. Any system
     message the client sends comes after them (and `/api/generate`'s own `system` text too).
  2. Temperature and maximum output tokens are **defaults**: a value in the request wins.
  3. The model is not changed (the compatible APIs require the client to name one).
* The routes pass `projectId` to `startRun`, so the `usage_events` row carries the project.

The Projects page shows each project's header line (`X-P2P-Project: …`) to copy, and **Open chat** opens the chat with
that project selected (`/app?project=<id>`).

```mermaid
sequenceDiagram
  participant C as API client (p2p_sk_ key)
  participant W as Web app
  participant E as Engine or gateway
  C->>W: POST /api/v1/chat/completions, X-P2P-Project: id
  W->>W: authenticate, resolveProject (owner check)
  alt not the caller's project
    W-->>C: 404 not_found (same as an unknown id)
  else owned
    W->>E: [system: project instructions] + client messages, project defaults
    E-->>W: tokens
    W-->>C: completion, usage recorded with project_id
  end
```

Also fixed: deleting a project deleted its chats (`conversations.project_id` is `ON DELETE CASCADE` and foreign keys
are on), although the Projects page says they are kept. `DELETE /api/projects/{id}` now moves them to "Chats"
(`project_id = NULL`) first.

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Using another user's project (and its instructions) by guessing or leaking its id | Lookup scoped by `owner_id`; another user's project answers exactly like an unknown id (404, same body) | OWASP API1:2023 (BOLA), CWE-639, CWE-204 |
| Malformed or oversized ids | UUID allow-list before any query; body field at most 64 characters | CWE-20, ASVS V5.1.3 |
| Confusing header and body | Both given and different: 400 `invalid_project` | CWE-20 |
| SQL injection through the id | Bound parameters only | CWE-89 |
| Instructions treated as code | Plain text sent to the model; never templated or evaluated by the server | CWE-1336 |
| Silent data loss on project delete | Chats are detached, not deleted; both statements owner-scoped | CWE-639 |

Instructions are **not a security boundary**. A model can be talked out of following them (prompt injection, OWASP
LLM01:2025), and on this network they are read by contributors' machines like the rest of the prompt. Do not put
secrets or access rules in them.

## How to use it
1. Create a project under **Projects**, write its instructions, save. Copy the `X-P2P-Project: …` line from its card.
2. Create an API key under **API keys**.
3. Call the API:
```bash
curl -s https://web.example/api/v1/chat/completions \
  -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -H 'X-P2P-Project: 6f1c2a9e-0000-4000-8000-000000000000' \
  -d '{"model":"llama3.2:1b","messages":[{"role":"user","content":"Summarize: ..."}]}'
```
OpenAI Python SDK: `client = OpenAI(base_url="https://web.example/api/v1", api_key=..., default_headers={"X-P2P-Project": "<id>"})`.
Ollama clients without custom headers: add `"p2p_project": "<id>"` to the JSON body.

## Dependencies
None added (zod, already used, validates the id).

## Limitations and known risks
* A project is per user; there are no shared team projects.
* API keys are not bound to a project; the client chooses per call. A key bound to one project would suit tools that
  cannot send a header or body field. `TODO`: optional project binding on API keys.
* The project's default model is not applied on the APIs (they require `model`).

## Troubleshooting
| Symptom | Fix |
|---|---|
| 404 `Project not found` | The id is not one of **your** projects (another account's id looks the same as a wrong id). Copy it from your Projects page. |
| 400 `Invalid project id` | Send the UUID only, without the `X-P2P-Project:` prefix in the value. |
| 400 `...name different projects` | The header and `p2p_project` disagree; send one of them. |
| Instructions seem ignored | Small models follow system prompts loosely; make them short and specific. |
