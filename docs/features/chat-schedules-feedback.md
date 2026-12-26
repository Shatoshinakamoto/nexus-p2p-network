# Scheduled prompts and shared ratings (gateway, ADR-059 SF1 + SF2)

Status: **built** 2026-12-07 (gateway phases SF1 and SF2). The chat app part (SF3, the private master repository) follows. The
design and every choice are in [chat-schedules-feedback-design.md](chat-schedules-feedback-design.md) and
[ADR-059](../DECISIONS.md).

## 1. Overview

* **Scheduled prompts.** A key holder saves a prompt with a repeat rule ("weekdays at 08:00 in New York"). The
  gateway runs it at those times and keeps the answers in the schedule's inbox until the chat app collects them. The
  browser does not need to be open.
* **Shared ratings.** People who opt in send a thumbs up or down (and a reason) for one of their own answers, so
  operators can see which models answer well. No prompt or answer text is sent.

## 2. How it works

```mermaid
flowchart LR
  App[Chat app or any client] -- POST /v1/schedules --> GW[Go gateway]
  GW -- sealed file per key --> Disk[(WORKSPACE_DIR/schedules)]
  Clock[Schedule clock, every 20 s] --> GW
  GW -- completeOnce / agent run, trust floor --> Node[Trusted or private node]
  Node -- answer --> GW -- sealed inbox entry --> Disk
  App -- GET /v1/schedules/{id}/results --> GW
  App -- POST /v1/feedback --> GW -- counts only --> Admin[GET /v1/admin/feedback/stats]
```

### 2.1 Kinds (S1)

| Kind | What runs | Needs |
|---|---|---|
| `ask` (default) | One chat completion: optional instructions as the system message, then the prompt. No tools, no files. | the model in the key's list |
| `plan` | A read-only agent run on a project with the read tools of the `review` bundle, minus anything that could wait for an approval, reach the internet or run code. Any approval request is refused. | `GATEWAY_AGENT_RUNS`, a role in the project |
| `auto` | An agent run with file tools (`list_files`, `read_file`, `search_text`, `find_files`, `write_file`, `make_directory`, `replace_in_file`; no commands, web or connectors). Each write is approved only when the Autopilot guard lets it through (protected paths and credential-like content wait for a person). | `GATEWAY_SCHEDULE_AUTO`, editor role, and the project owner's opt-in |

### 2.2 Repeat rules (S3)

| `repeat.kind` | Fields | Example |
|---|---|---|
| `hourly` | `minute` 0-59 | `{"kind":"hourly","minute":15}` |
| `daily` | `at` "HH:MM" | `{"kind":"daily","at":"08:00","tz":"Europe/Paris"}` |
| `weekdays` | `at` | Monday to Friday |
| `weekly` | `at`, `days` (mon..sun) | `{"kind":"weekly","days":["mon","thu"],"at":"07:30"}` |
| `once` | `once_at` (RFC 3339, at most a year ahead) | `{"kind":"once","once_at":"2026-12-24T09:00:00Z"}` |
| `cron` | `cron`: 5 fields (minute hour day month weekday) | `{"kind":"cron","cron":"0 9 * * mon-fri"}` |

`tz` is an IANA zone name (default `UTC`); the zone database is built into the gateway. A local time that does not
exist on a daylight-saving day is skipped that day. Cron accepts numbers, `*`, `,`, `-`, `/` and three-letter month
and weekday names (weekday 7 is Sunday; with both day fields restricted, either may match). No seconds field and no
`@` macros. **Every rule must keep at least one hour between runs** (the next 24 times are checked when it is saved).

### 2.3 Runs

* The clock looks for due schedules every 20 seconds and runs at most 4 at once.
* Every run re-checks the key (a deleted key pauses the schedule with `key_revoked`), `GATEWAY_SCHEDULES`, the
  key's model list, its monthly cap and rate limit, the project role and, for `auto`, the operator switch and the
  owner's opt-in. A failed check pauses the schedule with a fixed reason in `paused_reason`.
* A run that fails is tried once more after 5 minutes; if that fails too, a `failed` entry with the error code goes
  to the inbox.
* After downtime a schedule runs once (marked `late`), then continues from the next regular time: no burst.
* `POST /v1/schedules/{id}/run` runs it now (at most every 10 minutes) without moving the regular time.
* The answer goes into the inbox (newest 50, at most 2 MiB per schedule, kept 30 days); `plan` and `auto` entries
  carry the agent run id and the number of writes, and `held` when a write was left for a person.

### 2.4 Where it runs (S4)

| `trust` | Nodes |
|---|---|
| `trusted` (default) | trusted or private nodes |
| `own` | private nodes only |
| `key` | the key's own `min_trust` |
| `any` | any node the key may use (the app warns first) |

The key's own `min_trust` always applies, so `any` and `key` never go below it.

### 2.5 Ratings (S5)

`POST /v1/feedback {job, rating, reason?, comment?}` works for answers this key got in the last 7 days (the job id
is the `X-P2P-Job-Id` header of the answer, or `job_id` of a scheduled answer). A second rating of the same job
replaces the first. Reasons: `wrong`, `unhelpful`, `unsafe`, `slow`, `formatting`, `other`. With
`GATEWAY_FEEDBACK_COMMENTS` a comment of at most 280 characters is kept after redaction. With
`GATEWAY_FEEDBACK_REPUTATION`, see section 3.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Prompts or answers read from disk | AES-256-GCM with its own key file, random 96-bit nonce per seal, additional data = version + key id + schedule id + field; files 0600, written atomically; a key that does not open every stored value stops start-up | CWE-311, CWE-354, CWE-636, NIST SC-28, SP 800-38D, SP 800-57 |
| Plain storage chosen by mistake | `GATEWAY_SCHEDULE_PLAIN` must be set explicitly; warning at every start | CWE-312 |
| Schedule running after its key is gone | Re-checks every run; paused with a reason | NIST AC-2, CWE-613 |
| Runaway load or cost | 20 per key (setting), 1,000 per gateway, 16 KiB text, 4,096 answer tokens, 1 hour minimum gap, daily token cap, 4 runs at once, no burst, Run now every 10 minutes, 512 MiB of inboxes per gateway | CWE-770, CWE-400 |
| Cron strings as an attack | Own parser, closed characters, 120 characters, 60 items per field, bounded 5-year search; fuzzed | CWE-20, CWE-1333, CWE-835 |
| Zone names as paths | Embedded zone database; `Local`, `..`, `/` and `\` refused | CWE-22 |
| Unattended changes | Ask by default; Plan read-only and refuses every approval; Auto behind the operator switch, the owner's opt-in and the Autopilot guard, with no command, web or connector tools | OWASP LLM06, NIST AC-6 |
| Reading another key's schedules or answers | Owner check on every route; foreign ids answer 404 | CWE-639, OWASP API1 |
| Text in logs or admin views | Logs and stats carry ids, kinds, counts and fixed codes only | CWE-532, NIST AU-9 |
| Fake or flooding ratings | Own finished jobs only, 7-day window, one per job, 120 per key per hour | CWE-639, CWE-799 |
| Ratings identifying people | No prompt, answer, key id (HMAC under a random salt) or node name in stats; node name kept 7 days only with the feed on; comments redacted (e-mail, IP, URL queries, key-like strings) | CWE-359, CWE-532, NIST PT-2 |
| Ratings steering traffic | Feed off by default; only `down` with `wrong`/`unsafe`; weight 1; only after 3 distinct keys in 7 days; once per key and node per day; public nodes only; never raises a level; never voids credits | CWE-799, NIST SI-10 |

Formal compliance needs an assessment; following these controls does not by itself make the gateway compliant.

## 4. How to use it

```sh
# Operator: a separate key file, then switch schedules on (and ratings if wanted).
umask 077 && head -c 32 /dev/urandom > /etc/p2p-ai/schedule.key
export GATEWAY_SCHEDULES=on GATEWAY_SCHEDULE_KEY_FILE=/etc/p2p-ai/schedule.key
export GATEWAY_FEEDBACK=on            # optional

# Person: create a schedule.
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"title":"Go news","prompt":"Summarize what changed in Go this week.","model":"qwen2.5:7b",
       "repeat":{"kind":"weekly","days":["mon"],"at":"08:00","tz":"America/New_York"}}' \
  https://gateway.example/v1/schedules

# Read the answers, then remove one once saved.
curl -sS -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/schedules/sch_.../results
curl -sS -X DELETE -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/schedules/sch_.../results/res_...

# Pause or resume.
curl -sS -X PATCH -H "Authorization: Bearer $P2P_API_KEY" -d '{"state":"paused"}' https://gateway.example/v1/schedules/sch_...

# Rate an answer (job id from the X-P2P-Job-Id header).
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -d '{"job":"job-0123456789abcdef","rating":"down","reason":"wrong"}' \
  https://gateway.example/v1/feedback

# Scheduled Auto runs: the operator sets GATEWAY_SCHEDULE_AUTO=on, then the project owner opts in.
curl -sS -X PUT -H "Authorization: Bearer $OWNER_KEY" -d '{"on":true}' https://gateway.example/v1/schedules/projects/<pid>/auto

# Admin: counts, and the kill switch.
curl -sS -H "Authorization: Bearer $ADMIN_KEY" https://gateway.example/v1/admin/schedules/stats
curl -sS -X POST -H "Authorization: Bearer $ADMIN_KEY" -d '{"paused":true}' https://gateway.example/v1/admin/schedules/pause-all
```

Settings: [configuration/gateway-compose.md](../configuration/gateway-compose.md) (`GATEWAY_SCHEDULE*`,
`GATEWAY_FEEDBACK*`). Routes: [api/gateway.md](../api/gateway.md).

## 5. Dependencies

Go standard library only (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `time`, `time/tzdata`). No
new third-party module; `govulncheck` was run with the build (see test evidence).

## 6. Limitations and known risks

* Schedules and ratings are kept per gateway process; they cannot be combined with `GATEWAY_REDIS_URL` yet.
* The gateway holds scheduled prompts and their answers (sealed). A gateway compromised while running can read them;
  keep the key file and the data on separate backups.
* Finished jobs that may be rated are remembered in memory only: after a restart, answers from before it can no
  longer be rated.
* Runs are best effort to the minute; a busy network delays them. An `auto` run whose write is held waits for a
  person until the run's approval timeout.
* Ratings are a weak signal; small models with few ratings can be swayed. Stats show `distinct_keys` with the counts.

## 7. Troubleshooting

| Message or code | Meaning and fix |
|---|---|
| `schedules_off` (404) | The operator has not set `GATEWAY_SCHEDULES`. |
| `schedules_not_allowed` (403) | `GATEWAY_SCHEDULES=admin` and this is not an admin key. |
| `schedule_limit` (429) | Too many schedules for this key or gateway; delete one or ask for a higher `GATEWAY_SCHEDULE_MAX_PER_KEY`. |
| `a schedule may run at most once an hour` (400) | The rule's runs are closer than an hour; widen it. |
| `paused_reason: key_revoked` | The key was deleted; sign in with a valid key, create the schedule again. |
| `paused_reason: auto_not_opted_in` | The project owner switched scheduled Auto runs off. |
| inbox entry `skipped` / `daily_tokens` | The key's scheduled runs used `GATEWAY_SCHEDULE_TOKENS_PER_DAY` today. |
| start-up: `a sealed value does not open with GATEWAY_SCHEDULE_KEY_FILE` | The key file is not the one the data was sealed with; restore the right key. Nothing is overwritten. |
| `feedback_off` (404) | The operator has not set `GATEWAY_FEEDBACK`; ratings stay on the device. |
| `comments_off` (400) | Comments need `GATEWAY_FEEDBACK_COMMENTS`. |
| feedback 404 `not_found` | Not this key's job, unknown, or older than 7 days (or from before a restart). |

## 8. Test evidence

* [2026-12-07_111322Z_gateway-schedules_63bde32](../../HistoryTest/runs/2026-12-07_111322Z_gateway-schedules_63bde32/RUN.md):
  `go vet` and the full Go gateway module, 8 of 8 packages pass (gateway package 149 s). Verdict pass.
* [2026-12-07_111953Z_gateway-schedules_63bde32](../../HistoryTest/runs/2026-12-07_111953Z_gateway-schedules_63bde32/RUN.md):
  the schedule, rating and config-schema tests (all pass), `FuzzParseCron` 20 s (137,069 runs, pass), and the API
  docs check. Recorded as fail only because the docs check also reports two routes that were already missing on
  main (see the run's note); all 14 new routes are documented.
* [2026-12-07_112338Z_gateway-schedules_9ee13aa](../../HistoryTest/runs/2026-12-07_112338Z_gateway-schedules_9ee13aa/RUN.md):
  after merging main: `go vet`, full Go gateway module 8 of 8 packages pass, API docs check 430 routes, 0 missing.
  Verdict pass.
* [2026-12-07_112736Z_gateway-schedules_be721d2](../../HistoryTest/runs/2026-12-07_112736Z_gateway-schedules_be721d2/RUN.md):
  after merging main with PR 702: full Go gateway module 8 of 8 pass; API docs 0 missing. Verdict pass.
* [2026-12-07_112135Z_gateway-schedules_63bde32](../../HistoryTest/runs/2026-12-07_112135Z_gateway-schedules_63bde32/RUN.md):
  govulncheck, **invalid**: the installed govulncheck was built with Go 1.26 and cannot load this Go 1.27 module.
  No new third-party module was added; re-run with a Go 1.27 build of govulncheck on the PC.
