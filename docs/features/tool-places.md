# Where tools run: choose it, see it, change it during a run

Status: **built 2026-12-26**. Requested by Pheonix on 2026-12-26 (section A-3: people should choose "whether the mcp tools
services are handled by the peer/provider or by the end user or both"). Rows TRC-1..TRC-3 and TRC-6 of
[roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md](../roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md).

Code: `P2P-AI-Gateways/Go/internal/gateway/tool_route.go`, `tool_share.go`;
`P2P-AI-Web/TypeScript/src/lib/{places,chat-tools,chat-store}.ts`, `src/components/agent-tools.tsx`, `src/app/app/runs/page.tsx`,
`src/app/app/page.tsx`.

## 1. Overview

A model in an agent run calls tools. Each tool runs in one place:

| Place | What it means |
|---|---|
| `provider` | the machine of the provider that holds the project's copy: commands, tests, files, the web runner |
| `mine` | your own computer, through a tool share you opened (NEXUS Desktop) |
| `member` | the computer of another member of the project, through their share |
| `gateway` | the gateway itself: task board, project memory |
| `service` | a remote service behind a connector you signed in to |

You choose the places before the run, change them while it works, and see the place of every call.

## 2. How it works

`tools_run_on` in `POST /v1/agents/runs` lists the places a run may use. Without it every place may be used, as before.
The model is not told about tools of other places, and the gateway refuses a call of one. `POST
/v1/agents/runs/{id}/places` changes the list; it counts from the next call. `GET /v1/toolkits` says `runs_on` for every
tool, and the events of a call say `runs_on` too.

Tools on your own computer run through NEXUS Desktop. There each MCP server can be kept in a container, in Bubblewrap or
in a virtual machine (nexus-engine, `docs/features/contained-mcp-servers.md`). A share says which of its tools run
behind such a wall, and the website shows it.

### In the chat

The chat page has a **Tools** button. With tools chosen, a message starts an agent run instead of a plain answer:

```mermaid
sequenceDiagram
  participant P as Chat page
  participant W as Website server
  participant G as Gateway
  P->>W: POST /api/ui/chat/tools (message, project, tools, places)
  W->>G: POST /v1/agents/runs, with the chat's stored history and your own key
  W-->>P: run id; an empty answer with that id is in the chat
  P->>W: /api/workspaces/runs/... (state, calls, approvals, places)
  P->>W: POST /api/ui/chat/tools/{run} when the run has ended
  W->>G: GET /v1/agents/runs/{run}
  W-->>P: the answer, now stored in the chat
```

You can close the page while the run works. The answer is stored when you open the chat again.

## 3. How it is secure

- The gateway decides, not the model and not the page (NIST AC-3, OWASP LLM06).
- Checked at every call, and again after an approval, on the stored list (CWE-367).
- An unknown kind of tool counts as `provider`, so a new one cannot slip past a choice (CWE-636).
- A helper run can use only places that the run which started it may use (NIST AC-6).
- Only the key that started a run changes its places; another key gets 404 (CWE-639).
- In the chat, the answer is read from the gateway by the server and never taken from the page. Only the owner of the chat
  gets it; anybody else gets 404 (CWE-639). It is stored and counted once, also when two tabs ask together (CWE-362).
- The chat's rate limit, your token allowance and the chat project's licence rules apply to a message with tools too.
- What a share says about its walls is a claim of the computer that opened it. For your own computer that is you. For
  another member the website says "says it runs in a container" and does not call it checked.

## 4. How to use it

Website, **Chat**: press **Tools**, choose the gateway project, the tools and the places. The line above the message box
says how many tools the next message may use and where. While the model works, the chat shows its calls, asks for your
approval where a tool needs one, and lets you change the places. The next message waits for the answer. Afterwards "Tools of
this answer and where they ran" opens the list.

Website, **Agent runs**: choose "On a provider's machine", "On my computer" or both. During a run the same switches change
it, and each call shows where it ran.

```bash
curl … https://gateway.example/v1/agents/runs -d '{"project_id":"…","model":"…","messages":[…],"tools_run_on":["mine","gateway"]}'
curl … https://gateway.example/v1/agents/runs/$RUN/places -d '{"tools_run_on":["mine","provider"]}'
curl … https://gateway.example/v1/agents/runs/$RUN/places -d '{"tools_run_on":null}'      # every place again
```

An empty list means that no tool may run.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- A call that already started is not stopped by a change; cancel the run for that.
- In the chat the project of the tools (files on the gateway) and the chat project (instructions) are two different
  things, and you choose them separately.
- An answer with tools does not appear word by word; it is shown when the run has ended.
- The website counts a chat run's tokens when its answer is stored. A run whose chat is never opened again, and a run started
  on the Agent runs page, count only on the gateway.
- The chat page was tested against a pretend gateway, not yet with a real model that calls tools.
- `mine` needs NEXUS Desktop. A small program without the desktop is row TRC-7.
- A project's files on a provider's machine stay there. `mine` changes where tools run, not where the copy is.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| The model says it has no tool for something | Look at the switches; the tool's place is probably off. |
| `tool_place_off` in a call | The place was off at that moment. Turn it on, or let the model go on without. |
| "On my computer" shows no tools | Open a tool share for this project in NEXUS Desktop. |

## 8. Test evidence

| Run | What it showed |
|---|---|
| [2026-12-26_135457Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_135457Z_spaces_34ba26e/RUN.md) | Cloud: the Agent runs page in Chromium, places chosen before and changed during a run (pretend gateway) |
| [2026-12-26_135607Z_gateway_34ba26e](../../HistoryTest/runs/2026-12-26_135607Z_gateway_34ba26e/RUN.md) | Cloud: the gateway's full test suite, `tool_route_test.go` included |
| [2026-12-26_135431Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_135431Z_spaces_34ba26e/RUN.md) | Cloud: the website's unit tests |
| [2026-12-26_175633Z_web_97719ad](../../HistoryTest/runs/2026-12-26_175633Z_web_97719ad/RUN.md) | Cloud: website lint, types and 208 unit tests with `chat-tools.test.ts` passed. The run is marked failed: one browser test looked for the old name on the start page |
| [2026-12-26_175757Z_web_ffb12c7](../../HistoryTest/runs/2026-12-26_175757Z_web_ffb12c7/RUN.md) | Cloud: all 23 browser tests, tools in the chat included, after that test was corrected (pretend gateway) |
