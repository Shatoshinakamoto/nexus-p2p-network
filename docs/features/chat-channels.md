# Chat channels: Telegram, Slack and Discord (PRV-23m H3)

Status: **built 2026-12-07, off by default.** Design: the private master repository, `docs/features/chat-phase-m-design.md` section 2.3
(Pheonix chose "All three as designed" on 2026-12-07). Code: `P2P-AI-Gateways/Go/internal/gateway/channels.go`,
`channels_platforms.go`.

## 1. Overview

People can ask the same assistant from Telegram, Slack or Discord. Each chat-app account is linked once to the
person's own API key. A channel is **Ask only**: one model answer per message, with no tools, no approvals, no
connectors and no files. The key's model list, limits and trust floor apply to every message. The bridge does not
store messages or answers.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Person (chat app)
  participant B as Bot (Telegram / Slack / Discord)
  participant G as Gateway channels bridge
  participant W as Chat page (signed in)
  P->>B: /link
  B->>G: message (Telegram poll, Slack event, Discord interaction)
  G-->>P: one-time code ABCD-EFGH (10 minutes, Discord: only the asker sees it)
  P->>W: Channels: enter code, pick model
  W->>G: POST /v1/channels/links {code, model} (person's key)
  P->>B: a question
  B->>G: message
  G->>G: re-check key, model, limits, one Ask completion as that key
  G-->>B: answer (plain text, capped)
```

* **Telegram**: the gateway long-polls `getUpdates` (no inbound port). Private chats only; group messages are ignored.
* **Slack**: Events API to `POST /v1/channels/slack/events`; direct messages to the app only. The answer is sent with
  `chat.postMessage`.
* **Discord**: interactions endpoint `POST /v1/channels/discord/interactions` with slash commands `/ask prompt:<text>`,
  `/link` and `/unlink`. Replies are ephemeral, so only the asker sees them.
* Commands in every app: `/link`, `/unlink`; Telegram also takes `/start` (same as `/link`) and `/ask <text>`.
  Any other text is a question.
* Unlinked accounts get one fixed reply per hour that says how to link.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone else's chat account uses your key | The link needs the one-time code from the bot **and** your key on the chat page; codes are 40-bit CSPRNG, live 10 minutes and are used once; wrong codes count towards the address lockout | NIST IA-2, AC-2; CWE-307, CWE-294 |
| Forged webhook | Slack: HMAC-SHA256 over `v0:timestamp:body` with the signing secret, constant-time compare. Discord: Ed25519 over `timestamp + body` with the app's public key. Both checked on the raw body before any field is read, with a 5-minute window | CWE-345, CWE-347, CWE-208, CWE-294 |
| Slack retries answered twice | Event ids remembered in a bounded list (evicts the oldest) | ADR-053, CWE-770 |
| Tools run from a chat app | Ask only: no tools, approvals, connectors or files | NIST AC-6; OWASP LLM06 |
| Revoked key or changed model list | Re-checked on every message; a revoked key gets a fixed reply, never an answer | NIST AC-2, AC-3; CWE-613 |
| Spam and cost | Per-link hourly cap (`GATEWAY_CHANNELS_PER_HOUR`), 8 answers at once, the key's own limits, at most 5 links per key and 10,000 in all; code table refuses when full | NIST SC-5; CWE-770; ADR-053 |
| Bot token theft | Tokens and the signing secret in 0600 files, never logged or returned; HTTP errors that would show the Telegram URL (token in the path) are never logged; no redirects followed | CWE-522, CWE-532, CWE-601 |
| A link code or answer seen by others | Telegram private chats and Slack direct messages only; Discord replies are ephemeral | CWE-200 |
| Privacy | No message or answer text is stored or logged; the links file holds the platform user id, key id, model and time | CWE-359, NIST AU-9 |
| Another person's links | List and delete only the caller's own links | CWE-639 |

Formal compliance needs an assessment; this page lists the controls.

## 4. How to use it

Gateway operator:

```sh
# 1. Create the bots (BotFather for Telegram; a Slack app with chat:write and im:history, Event Subscriptions on
#    message.im pointing at https://<gateway>/v1/channels/slack/events; a Discord application whose Interactions
#    Endpoint URL is https://<gateway>/v1/channels/discord/interactions).
# 2. Put the secrets in owner-only files.
install -m 600 /dev/null /secrets/telegram.token && printf '%s\n' '<telegram bot token>' > /secrets/telegram.token
# 3. Settings
GATEWAY_CHANNELS=on
GATEWAY_CHANNELS_FILE=/data/channels.json
GATEWAY_CHANNELS_PER_HOUR=30
GATEWAY_CHANNELS_TELEGRAM_TOKEN_FILE=/secrets/telegram.token
GATEWAY_CHANNELS_SLACK_TOKEN_FILE=/secrets/slack.token            # xoxb-...
GATEWAY_CHANNELS_SLACK_SIGNING_SECRET_FILE=/secrets/slack.secret
GATEWAY_CHANNELS_DISCORD_APP_ID=123456789012345678
GATEWAY_CHANNELS_DISCORD_PUBLIC_KEY=<64 hex from the Discord developer portal>
```

Register the Discord commands once (application token, not stored by the gateway):

```sh
curl -X PUT -H "Authorization: Bot $DISCORD_BOT_TOKEN" -H 'Content-Type: application/json' \
  https://discord.com/api/v10/applications/$APP_ID/commands \
  -d '[{"name":"ask","description":"Ask the assistant","options":[{"type":3,"name":"prompt","description":"Your question","required":true}]},
       {"name":"link","description":"Get a link code"},{"name":"unlink","description":"Remove the link"}]'
```

Person: send `/link` to the bot, open the chat page while signed in, choose **Channels**, enter the code and pick a
model. Or with the API:

```sh
curl -H "Authorization: Bearer $KEY" -d '{"code":"ABCD-EFGH","model":"qwen2.5:7b"}' https://gw.example.org/v1/channels/links
```

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `GATEWAY_CHANNELS` | `off`\|`on` | `off` | Turns the bridge on (any key may link). Refused with `GATEWAY_REDIS_URL` (codes live in one process) |
| `GATEWAY_CHANNELS_FILE` | path | | Owner-only links file (required when on); a damaged or group-readable file stops start-up |
| `GATEWAY_CHANNELS_PER_HOUR` | 1-600 | 30 | Messages per link per hour |
| `GATEWAY_CHANNELS_TELEGRAM_TOKEN_FILE` | path | | 0600 file with the bot token |
| `GATEWAY_CHANNELS_SLACK_TOKEN_FILE` | path | | 0600 file with the `xoxb-` bot token (with the signing secret) |
| `GATEWAY_CHANNELS_SLACK_SIGNING_SECRET_FILE` | path | | 0600 file with the signing secret |
| `GATEWAY_CHANNELS_DISCORD_APP_ID` | digits | | Application id (with the public key) |
| `GATEWAY_CHANNELS_DISCORD_PUBLIC_KEY` | 64 hex | | Application public key; not a secret |

At least one channel must be configured when on.

## 5. Dependencies

None added (Go standard library: `net/http`, `crypto/hmac`, `crypto/ed25519`). Each platform's API terms apply.
Checked 2026-12-07.

## 6. Limitations and known risks

* One gateway process only (no Redis replicas): link codes live in memory.
* No conversation memory: each message is answered on its own.
* Answers are plain text capped at about 4,000 (Telegram), 3,900 (Slack) or 1,900 (Discord) characters.
* Telegram and Slack answers are visible in that chat app's own storage; the platforms are outside this system's
  control. Do not link a key whose model sees private project data.
* Platforms can change their APIs; the adapters are small and tested against recorded shapes, not live services.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Start-up: `GATEWAY_CHANNELS_FILE ... chmod 600` | `chmod 600` the links file |
| Log `channels: telegram poll failed (telegram refused (status 401))` | wrong bot token |
| Slack shows "Your URL didn't respond" | the gateway must be reachable over https at `/v1/channels/slack/events`, clocks within 5 minutes |
| Discord refuses the endpoint URL | wrong public key or app id; the endpoint must answer the PING over https |
| The bot answers "This assistant answers linked accounts only" | send `/link` and enter the code on the chat page within 10 minutes |
| "The key behind this link no longer works" | the key was revoked: `/unlink`, then link with a working key |

## 8. Test evidence

* `channels_test.go`: settings; codes (wrong, malformed, reused, per-key cap), strict link body, model allow-list,
  own links only, Ask answers through a mock node, not-linked reply once per hour, hourly cap, revoked key, busy,
  owner-only links file without message text, damaged file refused; Telegram end to end against a fake Bot API
  (groups ignored, no token or code in logs); Slack (challenge, bad signature, stale timestamp, retry dedupe, bot
  messages ignored, answer posted); Discord (PING, forged key, stale timestamp, ephemeral link code, deferred answer).
* Runs: see `docs/CHANGELOG.md` (2026-12-07, chat channels).
