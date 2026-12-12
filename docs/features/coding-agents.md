# Coding agents page (B4 agents matrix)

Added 2026-12-12 as part of batch B4 of the tool-triage plan. It builds on the gateway's Anthropic Messages and
OpenAI Responses dialects ([gateway-api-dialects.md](gateway-api-dialects.md), B2).

## 1. Overview

The desktop app's **Coding agents** page points the coding-agent command-line tools installed on this computer at a
P2P-AI gateway. It works in every role (node, both, gateway), because the gateway can be this computer's or another
one.

There is one row per agent:

| Agent | Gateway route it uses | What the app writes |
|---|---|---|
| Claude Code | `POST /v1/messages` (Anthropic Messages) | A settings file for `claude --settings`, plus the launcher `p2p-claude` |
| Codex CLI | `POST /v1/responses` (OpenAI Responses) | A Codex profile file used with `codex --profile p2p-network`, plus the launcher `p2p-codex` |

Each row shows whether the program is on PATH, the model (free text, with this gateway's catalog as suggestions),
the effort (Off, Low, Medium, High), and the launcher to run. **Save** writes the row's files and **Remove** deletes
only those files. The person's own `~/.claude/settings.json` and `~/.codex/config.toml` are never read or changed:
`claude` and `codex` keep working exactly as before, and `p2p-claude` and `p2p-codex` use the network.

The agents need a gateway key. **Make a key on this gateway** (shown when the open setup folder is a gateway) creates
a key named "coding agents" through the admin API and saves it without showing it. **Or paste a key** takes a key
for people from any gateway.

OpenCode was left out of this version: its config schema changed (v2 `providers` / `package` / `settings`) and is
not stable yet.

## 2. How it works

```mermaid
flowchart LR
  P[Coding agents page] -- agents_* commands --> R[Desktop core agents.rs]
  R -- owner-only 0600 --> K[(agents/network.key)]
  R -- 0600 --> C[agents/claude-code.settings.json]
  R -- 0600 --> X[CODEX_HOME/p2p-network.config.toml]
  R -- 0700 --> L[agents/bin/p2p-claude, p2p-codex]
  L --> CC[claude --settings ...] -- apiKeyHelper reads K --> G[Gateway /v1/messages]
  L --> CX[codex --profile p2p-network] -- auth command reads K --> G2[Gateway /v1/responses]
```

Files live in the app's data folder (`~/.p2p-ai` or `%APPDATA%\P2P-AI`, or the folder chosen on the Setup page)
under `agents/`. The Codex profile goes in Codex's home (`CODEX_HOME` when it is an absolute path, else `~/.codex`),
because that is where Codex reads profiles.

What the app writes, using the gateway `https://127.0.0.1:8090`, the model `qwen2.5:7b` and effort Medium (Linux
shown; paths shortened to `<data>`):

`<data>/agents/claude-code.settings.json` (Claude Code
[settings](https://code.claude.com/docs/en/settings), loaded on top of the person's own settings by `--settings`):

```json
{
  "apiKeyHelper": "cat '<data>/agents/network.key'",
  "effortLevel": "medium",
  "env": {
    "ANTHROPIC_BASE_URL": "https://127.0.0.1:8090",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "qwen2.5:7b",
    "ANTHROPIC_DEFAULT_OPUS_MODEL": "qwen2.5:7b",
    "ANTHROPIC_DEFAULT_SONNET_MODEL": "qwen2.5:7b",
    "ANTHROPIC_MODEL": "qwen2.5:7b",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "3600000",
    "CLAUDE_CODE_MAX_CONTEXT_TOKENS": "131072"
  }
}
```

- With effort Off, `"alwaysThinkingEnabled": false` replaces `effortLevel`, so Claude Code sends no `thinking` field.
- When the address is this setup's own gateway, `NODE_EXTRA_CA_CERTS` points at the setup's `tls/ca/ca.pem`.
- The three `ANTHROPIC_DEFAULT_*_MODEL` aliases are set because Claude Code's own model picker and sub-agents ask for
  them by alias.
- `CLAUDE_CODE_MAX_CONTEXT_TOKENS` is the "Context window" field. Claude Code needs it for model ids it does not know.

`<CODEX_HOME>/p2p-network.config.toml` (Codex [config reference](https://developers.openai.com/codex/config-reference)):

```toml
# Written by the NEXUS P2P desktop app (Coding agents page). Remove it there, or delete this file.
# Used only when Codex is started with --profile p2p-network (the p2p-codex launcher does that).
model = "qwen2.5:7b"
model_provider = "p2p-network"
# none turns the model's thinking off; low, medium and high turn it on.
model_reasoning_effort = "medium"

[model_providers.p2p-network]
name = "NEXUS P2P network"
base_url = "https://127.0.0.1:8090/v1"
wire_api = "responses"

# The key is read from the app's owner-only key file; it is never written here.
[model_providers.p2p-network.auth]
command = "/bin/cat"
args = ["<data>/agents/network.key"]
timeout_ms = 5000
refresh_interval_ms = 3600000
```

Launchers in `<data>/agents/bin/` (`.cmd` files on Windows):

```sh
#!/bin/sh
exec claude --settings '<data>/agents/claude-code.settings.json' "$@"
```

```sh
#!/bin/sh
# Only when the address is this setup's own gateway: Codex trusts its CA through CODEX_CA_CERTIFICATE.
CODEX_CA_CERTIFICATE='<setup>/tls/ca/ca.pem'; export CODEX_CA_CERTIFICATE
exec codex --profile p2p-network "$@"
```

On Windows, the key is read with
`powershell -NoProfile -NonInteractive -Command "[Console]::Out.Write([IO.File]::ReadAllText('<key>').Trim())"`.

**Effort.** Off maps to Claude Code `alwaysThinkingEnabled: false` and Codex `model_reasoning_effort = "none"`. The
gateway turns either into `think: false`. Low, Medium and High turn thinking on. The open models on the network think
or don't, so the level is a hint.

**Code:**

| Piece | File |
|---|---|
| Core (validation, rendering, atomic writes, read-back, key handling) | `P2P-AI-Desktop/core/src/agents.rs` |
| Key creation shared with the API keys page | `P2P-AI-Desktop/core/src/keys.rs` (`create_secret`, `secret_ok`) |
| Tauri commands `agents_view`, `agents_apply`, `agents_remove`, `agents_save_key`, `agents_forget_key`, `agents_make_key` | `P2P-AI-Desktop/app/src-tauri/src/main.rs` |
| Page | `P2P-AI-Desktop/app/src/pages/CodingAgents.tsx`; helpers `agentContext`, `effortLabel` in `app/src/view.ts` |
| Test helper (writes the files from the command line) | `P2P-AI-Desktop/core/examples/agents_config.rs` |
| End-to-end test with the real CLIs | `P2P-AI-Gateways/Go/internal/gateway/agent_clis_test.go` |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The key leaks through a config file, a log or the webview | The key is written once, to `agents/network.key` (mode 0600, data folder 0700). The agent files hold only the path. No command returns the key; the page clears the field right after Save; "Make a key" never shows it. | CWE-522, CWE-532, NIST IA-5 |
| A pasted value turns into a command in `apiKeyHelper` or a launcher | Rust allow-lists every value. Model ids allow `A-Za-z0-9._:/@+-` (first character alphanumeric, no `..` or `//`, at most 128). URLs must be https (http only on 127.0.0.1, localhost or [::1]) with no path, query, fragment, user info or backslash. File paths in commands must be absolute and use a fixed character set (no quotes, `$`, `;`, `&`, `|`, `%`, backticks). TOML and JSON values are escaped. | CWE-78, CWE-88, CWE-20 |
| The app overwrites or deletes a file it did not write | The Codex profile must start with the app's marker line; a file without it, or a link, is refused ("not ours"). Remove deletes only the app's files. The person's own settings files are never opened. | CWE-73, NIST CM-5 |
| Half-written files | Each file is written to a new temporary file (`create_new`, owner-only mode) and renamed into place. | CWE-367 |
| The setup's private CA is trusted for other servers | The CA is added only when the address equals this setup's own gateway, decided in Rust. Claude Code gets `NODE_EXTRA_CA_CERTS` only in its settings env; Codex gets `CODEX_CA_CERTIFICATE` only in its launcher. TLS verification is never turned off. | CWE-295, NIST SC-8 |
| An agent silently falls back to the person's own claude.ai or OpenAI login | Save is disabled until a key is saved, and apply refuses without the key file, so the agents always send the gateway key. | CWE-287 |
| A stray "coding agents" key with no holder | If saving the new key fails, the key is deleted on the gateway again. | NIST AC-2 |
| Accidental removal | Remove and Forget key ask first. Forget key says the key stays valid on the gateway until it is deleted on the API keys page. | NIST AC-2 |
| Hostile text in file names or models read back | Read-back keeps only allow-listed shapes, and React renders everything as text. The smoke test uses a file name `<img src=x onerror=...>`. | CWE-79 |
| Program detection runs untrusted code | Programs are only looked up on PATH, never run. | CWE-426 |

Prompts sent through the agents go to the gateway's nodes, which can be other people's computers. The page says so.
Choose a gateway and key you trust with your code.

## 4. How to use it

1. Install Claude Code and/or Codex CLI as their vendors describe.
2. Open the desktop app and choose **Coding agents**.
3. Get a key: press **Make a key on this gateway** (own gateway), or paste a key for people and press **Save key**.
4. Check the **Gateway address** (filled in with this setup's gateway when one is open) and the **Context window**
   (default 131072 tokens, range 8192 to 2000000; use the model's real window or less).
5. On each agent's row, choose a model and an effort and press **Save**.
6. Add the folder shown under "Good to know" (`<data>/agents/bin`) to PATH, then run `p2p-claude` or `p2p-codex`.

```sh
p2p-claude                              # interactive Claude Code through the network
p2p-claude -p "explain main.go"         # one prompt, print the answer
p2p-codex exec "add a test for parse()" # one Codex task
```

To undo, press **Remove** on the row (and **Forget key**), then delete the key on the API keys page if it should stop
working everywhere.

## 5. Dependencies

There are no new libraries. The core uses `serde`, `serde_json` and `getrandom` 0.2.17 (temporary file names), all
already in the crate, and the Rust standard library.

Agents used only as test tools, not shipped or bundled:

| Tool | Version tested | Use | CVE check |
|---|---|---|---|
| Claude Code (`@anthropic-ai/claude-code`) | 2.1.346 | e2e test `TestAgentCLIsThroughGateway` | Not shipped, so not checked. The person installs it themselves. |
| Codex CLI (`@openai/codex`) | 0.177.3 | e2e test `TestAgentCLIsThroughGateway` | Not shipped, so not checked. |

The config keys used were checked against each vendor's documentation on 2026-12-12 and confirmed with the real
programs in that test.

## 6. Limitations and known risks

- **Windows needs a PC check.** The `.cmd` launchers and the PowerShell key reader are unit-tested as text only. The
  real-CLI e2e ran on Linux.
- **Codex calls `GET /v1/models?client_version=...`** at start and logs a harmless decode error for the gateway's model
  list format. Requests still work.
- **One gateway and context window for all agents.** They are per page, not per row.
- **No fallback chain.** If the gateway is down, the agent fails. The person can still run `claude` or `codex`
  directly.
- **OpenCode, Gemini CLI, Qwen Code and other agents are not covered yet.**
- **The key file is plain text, protected by file mode only** (like `~/.ssh` keys). On Windows the file inherits the
  data folder's ACL (the user's profile).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "Not found on PATH" | The program is not installed, or the app was started with a different PATH. Install it, or start the app from a shell that has it. |
| Save stays greyed out | No key is saved yet. Make or paste a key first. |
| "Codex already has a p2p-network profile that the app did not write, so the app leaves it alone" (or "...is not a plain file...") | Rename or delete `<CODEX_HOME>/p2p-network.config.toml` yourself, then Save again. |
| Claude Code says it isn't signed in | It was started as `claude`, not `p2p-claude`, or the key file was deleted. Use the launcher; save a key again. |
| Codex hangs on "waiting for network" or reports a TLS error | The address is not this setup's gateway, so its private CA is not trusted. Use the gateway's public certificate, or use this computer's gateway address. |
| 401 from the gateway | The key was deleted or is for another gateway. Make or paste a new key. |
| "the context window must be a whole number of tokens from 8192 to 2000000" | Fix the Context window field. |

## 8. Test evidence

- Core: `agents::tests` (11), covering rendering for both agents and both OSes, every validator with hostile inputs,
  "not ours" refusal, owner-only modes, atomic replace, remove, save and forget key, and `local_gateway`.
- App: `tests/view.test.ts` ("Coding agents page is offered in every role", "agent context window") and the
  ui-smoke check "Coding agents: key is write-only, bad context refused, Save writes one agent, Remove asks first;
  hostile file name stays text (B4)".
- End to end: `TestAgentCLIsThroughGateway`. The core writes the files for both agents, then the real Claude Code
  2.1.346 and Codex CLI 0.177.3 run through a test gateway with a mock node and both print the node's answer. The key
  never appears in their output.
- HistoryTest runs (commit 64761af9, cloud):

| Run | What | Result |
|---|---|---|
| [2026-12-12_154552Z_desktop-core_64761af](../../HistoryTest/runs/2026-12-12_154552Z_desktop-core_64761af/RUN.md) | desktop core `cargo test` | pass: 219 passed, 0 failed (agents 11/11) |
| [2026-12-12_154643Z_desktop_64761af](../../HistoryTest/runs/2026-12-12_154643Z_desktop_64761af/RUN.md) | desktop `tsc`, `npm test`, build, ui-smoke | pass: 57/57 unit, 84/84 smoke |
| [2026-12-12_154630Z_gateway-agent-clis_64761af](../../HistoryTest/runs/2026-12-12_154630Z_gateway-agent-clis_64761af/RUN.md) | `TestAgentCLIsThroughGateway` with the real Claude Code 2.1.346 and Codex CLI 0.177.3 | pass: both answered through `/v1/messages` and `/v1/responses` |
| [2026-12-12_154614Z_gateway-agent-clis_64761af](../../HistoryTest/runs/2026-12-12_154614Z_gateway-agent-clis_64761af/RUN.md) | the same, first try | invalid: the variables were not exported, so the test skipped |
