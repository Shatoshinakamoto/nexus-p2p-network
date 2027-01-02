# Desktop app: the Node view (phase 1) and the Gateway view (phase 2, started)

**Added 2026-11-15** (restructure step 6; [plan](../restructure/desktop-app.md), [ADR-025](../DECISIONS.md)).
Code: [`P2P-AI-Desktop/app`](../../P2P-AI-Desktop/app). Its rules live in the [core](desktop-app-core.md).


> **Since 2026-11-23 the app carries its setup files** and writes them to `%APPDATA%\P2P-AI` or `~/.p2p-ai` (or a folder chosen with **Choose folder**); the volunteer no longer types a `deploy/volunteer` path. New setups start from the all-in-one choices. See [bundled-setup.md](bundled-setup.md).

> **Since 2026-12-26** fields offer choices, files have **Browse**, the sidebar opens with the everyday pages, and Ctrl+K finds every
> page: [desktop-easy-use.md](desktop-easy-use.md).

## 1. Overview

One window instead of setup commands. A volunteer picks the `deploy/volunteer` folder of a release, chooses Node,
Node and gateway, or Gateway in the header switch, fills in the settings (every setting has a hover hint), optionally
imports a join file, and presses **Set up**, then **Start**, **Stop** or **Status**. A gateway operator then writes one
**join file** per volunteer (Gateway view, added 2026-11-16). Every setting comes from
`deploy/volunteer/options.json`, so a new setup option shows up in the app with no app change.

**React redesign, phase R1 (2026-11-16):** the window is now a React + TypeScript app with a sidebar, light and dark
themes and the look Pheonix approved in the mockup ([plan](../restructure/desktop-visibility-and-redesign.md),
[ADR-027](../DECISIONS.md)). R1 moved every existing control without changing what it does: the role switch (Node,
Both, Gateway) sits at the top of the sidebar; **Setup** holds the folder, the Docker and Ollama line, the join file
import, the choices, Replace, Show command, Set up, Start, Stop, Status and the live log; **Nodes and join files** and
**API keys for people** are the Gateway pages. Start and Stop are also in the header. Home shows the Docker and
Ollama check and the container status; the other sidebar pages are marked "soon" and say what they will show.

**Phase R2 (2026-11-16): pages on data the app can already reach.** All read-only:

* **Containers and logs** (every role): this setup's containers with state, health and image, and the newest 100 to
  2000 log lines of one container with Docker's timestamps and a text filter. Opt-in refresh every 5 s. **Follow**
  (added 2026-11-17) streams one container's new lines as Docker writes them (`docker compose logs --follow`): one
  stream at a time, every line masked in Rust before it reaches the page, the view keeps the newest 4000 lines, the
  stream stops when the box is cleared, another container is picked, the page is left, after 30 minutes or when the
  app closes.
* **Gateway overview** (Both, Gateway): version and uptime, nodes online, tokens and requests of the last 24 hours with
  an hourly bar chart, the nodes table and the ten heaviest keys.
  **Rebalance** and each node's **Drain**, **Quarantine** and **Ready** (added 2026-11-17, ported from the website's
  admin pages, plan section 5.5 step 1): each asks first, the admin key stays in Rust, the node name and state are
  allow-listed before sending, and the gateway audits the change. The table also shows a node's scheduler state and cluster.
* **Live jobs** (Both, Gateway): the newest jobs with state, stage, model, progress, time left and the sending key id.
* **Audit log** (Both, Gateway): every admin change, refused admin request and federation event, filterable by kind.
* **Toolkit calls** (Both, Gateway): calls, errors, refusals, approvals and timings per tool, and the newest calls
  (counts only; the gateway keeps no arguments there).
* **Model catalog** (Both, Gateway): the allowed models with pinned digests, sizes and sources, and pulls in progress.
* **Why this node?** (Both, Gateway): type a model name (and optionally the trust level a request needs) and the
  scheduler explains where that request would go now: every candidate with its score split into six parts, and every
  node it left out with the reason. A dry run; nothing is reserved.
* **Missions** (Both, Gateway): Autopilot and auto-improve missions with state, approvals waiting, checks passed, tasks
  done, cycles and tokens, plus the totals and the daily token cap. Says so when missions are off on the gateway.
  **Mission controls** (added 2026-11-17, plan section 5.5 step 4): **Pause** a running mission, **Resume** a paused
  one, **Stop** either for good (red), and **Dossier** shows an Autopilot mission's completion record (checks, their
  output as plain text, which environment they ran on and which they did not). Only the buttons the mission's state
  allows are shown; each change asks first. Starting a mission, a project's Autopilot and Auto Improve switches,
  proposals and step approvals stay with the project's owner (website or TandemForge): the gateway does not let the
  admin key do those, on purpose.
* **Federation** (Both, Gateway): this gateway as a member of a hub (link state, limits, tokens served), as a hub (its
  member gateways, connected or not), and its discovery adverts. Parts that are off are left out.
  **Federation controls** (added 2026-11-17, ported from the website, plan section 5.5 step 3): on a hub, **Approve**
  a waiting member gateway at the level picked above the table (trusted or public, never private), **Make public** or
  **Make trusted** to change it, **Revoke** to cut it off at once, and a **Cluster** list per member to move it.
  **Clusters** lists the hub's clusters with **Make cluster** and **Delete** (only an empty one). **Join tokens** lists
  the tokens (never the token itself) with **Revoke**, and **Write token file** makes a new one: the token goes from
  Rust straight into a new file you name, readable only by you, which the member gateway's operator uses as
  `GATEWAY_FEDERATION_TOKEN_FILE`. On a member, **Leave hub** ends the link at once. Every change asks first;
  revoking and leaving are red.
* **Experimental** (Both, Gateway): which experimental features are on, mission limits, and idle evaluation pass
  rates per model and environment. **Switch every mission off** (red) stops every running or paused mission at once
  and refuses new ones until **Switch missions on**; switching on restarts nothing. **Pause idle evaluations** and
  **Resume idle evaluations** control the gateway's idle-time evaluations ("auto-train"; no model is trained), an
  admin-only switch the gateway keeps across restarts. Each asks first (added 2026-11-17, step 4).
* **Gateway settings** (Both, Gateway): every `GATEWAY_*` setting with its group, type, default, range and help, with
  search and a group filter; the presets; and **Check a change**, where `NAME=value` lines are run through the gateway's
  own start-up rules. **Save to this setup** (added 2026-11-17) keeps settings that pass in the setup folder's
  `gateway-settings.env`, which `compose.yml` loads into the gateway; they apply on the next Start. The gateway checks
  the whole merged set first and nothing is written unless it passes. **Saved in this setup** lists the file with a
  Remove button each, and the settings `compose.yml` sets itself, which cannot be saved here. Current running values are
  never shown, and secret settings cannot be typed there
  ([configuration/gateway-settings-env.md](../configuration/gateway-settings-env.md)).
* **Agent runs** (Both, Gateway; added 2026-11-17, G-5): every key's agent runs with state, model, steps, tool calls and
  approvals waiting, plus counts per state. Reads the Go gateway's admin route `GET /v1/admin/agents/runs`; a run's
  result and tool arguments are never shown. Says so when agent runs are off.
* **Start and Stop** stream Docker's output into the live log line by line, like Set up.
* **Home** shows its own container table. It used to show the shared Setup log, so after Show command it showed the
  command (found in the R1 window check on the PC).

* **Edit limits** on API keys for people: a user key's monthly tokens and lowest node trust, changed in place (the key
  itself stays). Making a key's prompts go to public nodes asks first. Needs the Go gateway from 2026-11-17
  (`PATCH /v1/admin/keys/{id}`).

Still open from the R2 list: the remaining operator pages (scheduler explanation, agent runs, missions, settings,
federation, experimental) follow in the next R2 slices.

**Phase R3 (2026-11-17): the Node pages.** Read-only, for the Node and Both roles. The app asks this setup's node
container (`docker compose -p p2p-volunteer exec -T p2p-node wget ...`) with fixed URLs only; no port is published.

* **Models**: what the node serves (`P2P_NODE_MODELS`), what its Ollama holds on disk (size, family, quantization,
  digest, date) and what is in memory now with its VRAM, plus "This computer" (CPU, memory, each GPU's readings, the
  node's counters). A served model not downloaded yet is named under the table.
* **Activity**: every command the gateway sent the node, newest first: when, the command, the workspace file or model
  it touched, how it ended (ok, refused, failed, handed to a runner, with the error code) and how long it took.
  **Show only refused and failed** narrows it. The node keeps the last 500 and never their contents (NODE-SPEC 9.1).
  A node build without the list (Go before 2026-11-17, the other four languages before 2026-11-21) answers 404: the page says to update the node. On a gateway-only computer the
  page reads nothing and points to Live jobs and the Audit log.
* **Files and history** (Node and Both, added 2026-11-17): the project copies this computer's node holds, newest
  change first, and for the chosen copy a timeline grouped by day: files added, changed (size before and after),
  moved (old to new path) and deleted, new folders, snapshot restores and copies from the gateway (version and file
  count), with lines added and removed for text files up to 1 MiB and the tool that made each change. A path filter
  narrows it. Read from the node's file history (NODE-SPEC 9.2, Go node from 2026-11-17, Python node from 2026-11-21; an older
  node says to update its image). No contents or diffs: the node keeps only what changed and how much. On a gateway-only computer
  the page points to Toolkit calls.
* **Network** (every role, added 2026-11-17): on a node, **The gateway your node works for**: joined or not (from
  the node's own status), the gateway's id, the address the node dials (scheme, host and port only), whether it is on
  this computer or reached through this setup's relay (linked to Connectivity), how the gateway's certificate is
  checked (pinned fingerprint, CA file, system trust, or plain http in amber), and the node's name and count. A value
  in `.env` with the wrong shape is not shown and a note says which. With a gateway, **Network map**: the hub this
  gateway is a member of, this gateway (version, routing, uptime, discovery), the member gateways it is the hub for,
  and its nodes grouped by cluster, online or not; Open Federation and Open Nodes hold the controls.
  **Benchmark provider** (added 2026-12-26) lets this computer score public Hugging Face models for a gateway, when the
  installer or the setup folder has the programs for it ([page](benchmark-desktop-kit.md)).
* **Security** (every role, added 2026-11-17): **Run the isolation check** runs this setup's isolation probes again
  (the same `probe-*` services setup runs after every start, chosen from `.env` as setup.sh chooses them) and shows,
  per internal network, each address tried, what it must be and whether that held. A probe without its summary line
  or with a non-zero exit is never shown as isolated. **Outgoing requests** lists every request a web tool sent
  through the egress proxy (time, kind, host, outcome, sizes, time taken), refused ones marked, with **Show only
  refused**; a setup without web tools says nothing can leave. On a node, **Commands your node refused** counts the
  refused commands by reason and links to Activity; with a gateway, a pointer to the Audit log.

**Account page (2026-11-23, ADR-030 A3, [desktop-account-sign-in.md](desktop-account-sign-in.md)).** Sign in with a P2P-AI account in the system browser (loopback PKCE, refresh token in the OS keychain): profile, own password, sessions with End, sign-out; on a gateway computer, Use for my gateway fills Setup's `accounts-homes` option and Check my gateway asks the running gateway. Every role; bottom group.

**P2P-AI-Stuns (2026-11-23, ADR-032 phase 5).** The Connectivity page's **STUN servers for this setup** panel lists
the P2P-AI-Stuns servers from the master's signed list, verified in Rust and marked **Project** or **Volunteer**. If
there is no list, it says why: no master address in this release yet, opted out, or the list failed its checks. The
Setup page's STUN field gets a **Use P2P-AI-Stuns** button beside **Use TandemForge template** while a verified list
is available. It fills in up to four of the listed servers, which then go through the same checks as a typed value.
See [p2p-ai-stuns.md](p2p-ai-stuns.md) and the core's `master_list` in [desktop-app-core.md](desktop-app-core.md).

**Connectivity page (2026-11-17, ADR-026 phase 5, [nat-traversal-design.md](nat-traversal-design.md#49-what-users-and-operators-see-desktop-app)).**
Read-only, in every role (2026-12-07: in Gateway and Both, **Services this gateway runs for others** reads the
gateway's relay and rendezvous counters on a click, through the admin API in Rust, `reach_op_stats`, core
`reach_ops.rs`):

* **Can others reach me?**: **Check now** runs the reach image's NAT self-test (`p2preach natcheck --json`) in a
  locked-down throw-away container on this computer's Docker network, against this setup's relays (each relay is also a
  STUN server). The answer per IPv4 and IPv6: Open, Cone NAT (punching works), Symmetric NAT, No UDP or Unknown, in
  plain words, with each server's round trip. **Also ask public STUN servers** is off by default and says that Google
  and Cloudflare then see this computer's public address (decision Q2). The public address stays hidden until **Show**.
* **This setup's connectivity**: the gateway's relay, rendezvous services and the name nodes dial, and the node's
  gateway relays and rendezvous, all read from `.env`. Settings stay on the Setup page.
* **Gateway's connectivity agent** (`reach-agent`) and **Node's way to its gateway** (`gateway-relay`): the relay
  tunnel, each rendezvous registration, punches that worked and did not, the last punch, direct and relayed
  connections, the path in use now (relay, punched QUIC, or since phase 4b TLS over TCP) and router mapping, read
  from the last 2000 lines of the container's log.
  **Refresh every 10 s** is opt-in.
* **Links** (phase 5b, 2026-11-23), under the node's panel: one row per gateway this node reached, with the path of
  the latest connection, the round trip of the direct path (QUIC smoothed RTT, or the TCP connect time), bytes sent and
  received, direct, relayed and failed connections, since when, and the last upgrade attempt (punch). The gateway id is
  shortened to 12 characters and shown whole on hover. Read from the dialer's `p2preach dial ... gateway=<id>` and
  `reach dial ... gateway=<id>` lines; only 40-hex ids make a row (CWE-20), at most 32 rows (CWE-400), byte counts
  saturate instead of wrapping. A dialer older than phase 5b logs no `gateway=` on its connection lines: its links
  then show only the punch state, while the totals above still count every connection.

Since 2026-12-07 the page also shows operator statistics for relays (volunteer-relay.md, reach_stats). Since 2026-12-12
(PRC-B-38, [reach-mode.md](reach-mode.md)): a direct link to a LAN address shows as **LAN (direct, QUIC)** or **LAN
(direct, TLS over TCP)** (dialer field `net=lan`), and **Services this gateway runs for others** shows the gateway's
**Reach mode** (`GATEWAY_REACH_MODE`, set on the Gateway settings page) and the settings it turned off.

## 2. How it works

**Container engine (added 2026-11-21, [container-engines.md](container-engines.md)).** The diagrams say `docker`;
the app runs `podman` instead when the setup was made with Podman. It reads `P2P_CONTAINER_ENGINE` from the
setup's `.env` (setup.sh writes the engine it used), then the same variable in the app's environment, else tries
Docker, then Podman (`version` must answer). The choice is one of two fixed program names (`core/src/engine.rs`,
CWE-78). The Setup page's host line names the engine that answered, and **Container engine** (its own group right
after the role since ADR-037 P2, 2026-11-30; before, under Advanced) picks it for `setup.sh --engine`; Open reads it
back from `.env`. The **Windows jobs** group and the "Windows jobs on this computer" panel (Codex sandbox set up and
runner) are described in [desktop-config-gateway-sandbox.md](desktop-config-gateway-sandbox.md) section 2.3.

```mermaid
sequenceDiagram
  participant V as Webview (TypeScript)
  participant R as Rust shell (Tauri commands)
  participant C as p2p-desktop-core
  participant S as setup.sh / setup.ps1
  participant D as docker compose -p p2p-volunteer
  participant G as Gateway admin API
  V->>R: load_options(dir)
  R->>C: Catalog::from_json
  R-->>V: the checked list
  V->>R: import_join(path)
  R->>C: JoinFile::parse, write token 0600
  R-->>V: node choices (token as a file path)
  V->>R: run_setup(dir, request)
  R->>C: build_args (allow-lists, requires, confirmations)
  R->>S: spawn with the argument list (no shell)
  V->>R: compose(start|stop), status
  V->>R: issue_join(dir, hours, path)
  R->>C: issue (read the setup folder, parse back), write_new 0600
  R-->>V: gateway id, URL, expiry (never the token)
  V->>R: nodes(dir), set_approval(dir, peer id, approve, trust)
  R->>G: HTTPS 127.0.0.1:8080, stack CA only, admin key from secrets/
  R->>D: fixed arguments, our project only
  V->>R: containers(dir), container_logs(dir, service, lines)
  R->>D: ps --all --format json / logs --tail N service (name allow-listed)
  V->>R: gateway_overview, gateway_jobs, gateway_audit, gateway_tools, gateway_models (dir)
  R->>G: GET /v1/status, /v1/admin/usage/history, /v1/admin/jobs, /v1/admin/audit, /v1/toolkits/stats, /v1/admin/models/catalog
```

| Part | File | Job |
|---|---|---|
| View logic | `src/model.ts` | Which controls a role shows, `requires` switches, the request, the `opens` list; no DOM, tested with `node --test` |
| View (React, since R1) | `src/main.tsx`, `src/App.tsx`, `src/pages/*.tsx`, `index.html` | Sidebar, pages and header; renders every value as React text; asks twice for each `opens` choice |
| View state and IPC | `src/state.tsx`, `src/ipc.ts`, `src/view.ts`, `src/theme.tsx` | Shared setup state; one typed wrapper per Rust command; pages per role, theme choice and result text (no DOM, tested with `node --test`) |
| Components and look | `src/components/ui/index.tsx`, `src/components/ui/confirm.tsx`, `src/styles.css` | Our own Button, Panel, Field, Select, Checkbox, Badge, Hint (Radix Tooltip) and a native `<dialog>` confirmation; Tailwind CSS 4 with light and dark colour tokens |
| Read-only views (R2) | `core/src/observe.rs`, `src/pages/Containers.tsx`, `src/pages/Gateway.tsx`, `src/live.ts` | Parse and bound Docker's container list and the gateway's status, usage, jobs and audit answers; the pages that show them; Start and Stop with the live log |
| More read-only views (R2 slice 3) | `core/src/insight.rs`, `src/pages/Insight.tsx` | Scheduler explain, missions, experimental features, federation and the settings schema; the settings check; the five pages that show them |
| Usage page (B4, 2026-12-12) | `core/src/usage.rs`, `src/pages/Usage.tsx`, `src/usage.ts` | This month's tokens over every key, a year of daily totals as a heatmap, the week's top models and keys, and the tokens-saved ledger; command `gateway_usage` ([usage-page.md](usage-page.md)) |
| Coding agents page (B4, 2026-12-12) | `core/src/agents.rs`, `src/pages/CodingAgents.tsx` | Points Claude Code and Codex CLI on this computer at a gateway with their own settings or profile file and a launcher, and an owner-only key file; commands `agents_view`, `agents_apply`, `agents_remove`, `agents_save_key`, `agents_forget_key`, `agents_make_key` ([coding-agents.md](coding-agents.md)) |
| Shell | `src-tauri/src/main.rs` | Thirty-one commands: `load_options`, `current_setup`, `check_host`, `preview_command`, `import_join`, `issue_join`, `nodes`, `set_approval`, `keys`, `create_key`, `delete_key`, `update_key` (R2), `run_setup`, `status`, `compose` (streams since R2), and since R2 `containers`, `container_logs`, `gateway_overview`, `gateway_jobs`, `gateway_audit`, `gateway_tools`, `gateway_models`, and since R2 slice 3 `gateway_explain`, `gateway_missions`, `gateway_experimental`, `gateway_federation`, `gateway_settings`, `check_settings`, and since 2026-11-17 `gateway_agent_runs`, `gateway_saved_settings`, `save_gateway_settings`; since 2026-12-12 (B4) also `gateway_usage` and `agents_view`, `agents_apply`, `agents_remove`, `agents_save_key`, `agents_forget_key`, `agents_make_key` |
| Settings | `src-tauri/tauri.conf.json`, `src-tauri/capabilities/default.json` | Window, CSP, no plugins ([configuration page](../configuration/desktop-app.md)) |

On Windows `run_setup` starts `setup.ps1` (which runs `setup.sh` in Git Bash); elsewhere `bash setup.sh`. Its output
reaches the window line by line while it runs (live setup log, added 2026-11-16): Rust reads both output streams,
masks each line and sends it over a Tauri channel that belongs to that one call; the view keeps the newest 400 lines.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The webview runs programs or reads files | No Tauri plugin is enabled; the capability grants only `core:default`; only the 109 typed commands listed in `main.rs` exist | CWE-78, NIST AC-6 |
| Injected script in the page | CSP `default-src 'self'`, no remote content, `freezePrototype`; React renders every value as text, and the app never uses `dangerouslySetInnerHTML` (checked by the UI smoke test with a node named `<img src=x onerror=...>`) | CWE-79, ASVS V14.4, V5.3.3 |
| A UI library breaks the CSP or loads remote content | Styles are one built file (Tailwind), fonts are the system's, icons are inline SVG (lucide); confirmations use the native `<dialog>` because Radix's dialog scroll lock injects a `<style>` element that `style-src 'self'` refuses; the UI smoke test fails on any CSP violation or request outside the app | ASVS V14.4, NIST SC-18 |
| A click approves or deletes by accident | The confirmation dialog's default is Cancel: Escape, closing or a second question answer no | NIST AC-3, AC-2 |
| A damaged stored theme value | The theme preference in `localStorage` is read through an allow-list (`system`, `light`, `dark`) | CWE-20 |
| A choice becomes a command or an option | `build_args` in Rust checks every value; programs get an argument list, never a shell string | CWE-20, CWE-78, CWE-88 |
| Something opens by accident | Every `opens` choice asks twice in the view, and Rust refuses it unconfirmed | NIST CM-7 |
| The token leaks | The join file is read in Rust; the token is written to a 0700 folder as a 0600 file and only its path reaches the page or setup | CWE-214, CWE-522, CWE-532 |
| A written join file leaks the token | Built in Rust from the setup folder; written new and owner-only, never over an existing file; the page gets the id, URL and expiry only; the view tells the operator to send it privately | CWE-522, CWE-532, CWE-59 |
| A node gets users' prompts by mistake | Approve asks first, naming the node and its claimed hardware, which become its limits; Revoke stops it at once. The admin key stays in Rust and goes only to 127.0.0.1 over TLS to the stack's CA | NIST AC-3, CWE-522 |
| An API key leaks | A new key goes from the gateway's answer into a new owner-only file in Rust; the page gets its id and name only; only user keys are made, the root key cannot be deleted | CWE-522, CWE-532, NIST AC-6 |
| An edited `.env` steers the form | Only seven fixed keys are read; each value must pass the options list's allow-list for that option and role or it is dropped; no secret is read | CWE-20, NIST SI-10 |
| The computer check reaches another machine or hangs | Ollama is asked only on a loopback address with a 2 s limit and a 4 KB answer cap; `docker version` has fixed arguments and is stopped after 15 s; only a short plain version string is kept | CWE-918, CWE-400, CWE-20 |
| Hostile node names | Node names and models are other people's claims: bounded in Rust, shown with `textContent` | CWE-79 |
| Secrets in shown output | Output is cut to 64 KB and long key-like runs are replaced by `[hidden]`; the live log masks every line in Rust before it is sent, cuts lines at 4 KB and keeps 400 lines in the view | CWE-532, CWE-400 |
| Other containers are touched | Docker calls are fixed to `docker compose -p p2p-volunteer`; actions are `up -d --wait` and `stop` only, never `down -v` | NIST AC-6 |
| A wrong folder runs a different script | The folder must be absolute and hold `setup.sh` and `options.json`; it is resolved once | CWE-73 |
| A key edit widens access by mistake (R2) | Only user keys offer Edit; only the cap and trust level are sent (the gateway refuses any other field, and admin keys); setting a key to public nodes asks first, Cancel is the default | NIST AC-3, AC-6, CWE-915 |
| A container name becomes a Docker option (R2) | `container_logs` accepts only 1 to 63 of `a-z 0-9 _ . -` starting with a letter or digit, so it can never start with `-`; the line count is clamped to 10..2000; only our Compose project is asked | CWE-88, CWE-20, NIST AC-6 |
| Hostile text in logs, node names or refused request paths (R2) | Rust removes control characters and cuts each field (names 80, paths 200 characters) and caps lists at 1000 rows; logs are masked like setup output; the view renders text only (the UI smoke test uses `<script>` in a log line, `<b>` in a node name and `<img>` in an audit path) | CWE-79, CWE-117, CWE-400 |
| A typed log filter hangs the window (R2) | The filter is a plain substring test, never a regex from typed text; at most 2000 lines are shown | CWE-1333, CWE-400 |
| The new pages poll a gateway too often (R2) | Refresh is a button; automatic refresh is opt-in, 5 s apart, stops when the page closes and stops after an error | CWE-400 |
| The audit log exposes callers' addresses (R2) | Read on demand from the operator's own gateway with the admin key held in Rust; the app keeps no copy | NIST AU-9, AU-6 |
| A typed model name, trust level or setting reaches the gateway unchecked (R2 slice 3) | Rust checks them with the gateway's own allow-lists first: model names `[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}`, trust `private`/`trusted`/`public`, setting names `GATEWAY_[A-Z0-9_]{1,64}`, at most 128 settings, one-line values up to 4096 characters | CWE-20 |
| A secret is typed into the settings check (R2 slice 3) | Rust reads the gateway's schema and refuses every setting of type `secret` before anything is sent; secrets are set in Setup only. The settings page shows defaults and help, never current values | CWE-522, CWE-602 |
| A dry run changes the gateway (R2 slice 3) | Only `POST /v1/admin/scheduler/explain` (reserves nothing) and `POST /v1/admin/config/validate` (saves nothing) are sent; the federation, missions and experimental pages only read, their switches stay in the gateway's own tools | NIST AC-6 |
| Hostile member labels or mission goals (R2 slice 3) | Cut and stripped of control characters in Rust, shown as text (the UI smoke test uses `<u>` in a node name, `<s>` in a goal and `<em>` in a member label) | CWE-79, CWE-117 |
| A saved setting turns off a stack security setting (2026-11-17) | Rust reads `compose.yml` and refuses every name its gateway block sets (TLS, secret files, P2P-only, private nodes, dev tools); Compose's own values also win over the file, which the volunteer compose check confirms | CWE-693, NIST CM-6 |
| A saved value is read differently by Compose (2026-11-17) | Values are one line with no quote, backslash, backtick, `#` or `$`, so no quoting, comment cut or `${}` substitution applies | CWE-74, CWE-20 |
| An unchecked or half-written settings file (2026-11-17) | The gateway validates the whole merged set before the write; the file is a new temp file renamed into place, owner-only on Unix; secret-type settings are refused by the gateway's schema | NIST CM-3, CWE-367, CWE-732, CWE-522 |
| The Agent runs page leaks run contents (G-5) | The admin route returns state, counts and ids only, never a result or tool arguments (a Go test checks for a leaked argument); strings are cut in Rust and shown as text | CWE-200, CWE-79 |
| The NAT check leaks this computer's public address (Connectivity) | Only this setup's own relays are asked unless the operator ticks the public STUN box, which names who then sees the address; the address is hidden on the page until Show; log lines have every IPv4 and bracketed IPv6 address replaced by `<address>` in Rust | CWE-359, CWE-532, NIST AC-21 |
| The NAT check container gets more than it needs (Connectivity) | `docker run --rm --pull never --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10008:10008 --memory 64m --pids-limit 32`, a 5 s STUN timeout; the image name and every relay URL must pass allow-lists from `.env`; at most 4 STUN servers; the answer is read up to 64 KiB | CWE-250, CWE-400, CWE-88, NIST AC-6, CM-7 |
| Hostile text in agent logs or STUN answers (Connectivity) | Parsed into typed fields in Rust, details cut and stripped of control characters; the page renders text only (the UI smoke test names a server `<img src=x onerror=...>`) | CWE-79, CWE-117 |
| A forged or replayed P2P-AI-Stuns list (Connectivity, Setup) | The Rust core verifies the master's two-level signature under root keys built into the app, the list kind and its one-hour window; it parses strictly and checks every entry's shape. Nothing is fetched when the setup opted out (`P2P_MASTER=off`) or the release has no master address. Plain http is allowed only to loopback (local test). The view shows hosts as text only (ADR-032 phase 5) | CWE-345, CWE-347, CWE-294, CWE-694, CWE-79, NIST SC-8 |
| The Connectivity page polls too often | Refresh is a button; the 10 s refresh is opt-in and stops when the page closes | CWE-400 |
| The dev server is reachable from the LAN | Vite listens on 127.0.0.1 only | NIST SC-7 |

This follows the project's standards; it is not a compliance claim. Signed installers and updates come with step 8.

## 4. How to use it

```bash
cd P2P-AI-Desktop/app
npm ci                 # from the lockfile
npm test               # view logic tests
npm run tauri dev      # opens the window (needs Rust; on Linux also webkit2gtk 4.1)
npm run tauri build    # an installer for this platform
```

In the window: type the full path of `deploy/volunteer` and press **Open**; pick the role; for **Node**, type the join
file's path and press **Import**; change settings (hover for hints); **Show command** previews the exact setup
command; **Set up** runs it and shows its log as it goes; then **Start**, **Status**, **Stop**. See [commands/desktop-app.md](../commands/desktop-app.md).

**Check this computer.** When the window opens, and again on every Open, a line above the settings says whether
Docker is running (and its version) and whether an Ollama answers on this computer. Docker is required; a node uses
a local Ollama first and otherwise gets the bundled one. The check runs `docker version` (stopped after 15 s) and asks
`http://127.0.0.1:11434/api/version` (2 s); it changes nothing.

**Minimum hardware (2026-12-06).** Below that line, "This computer" lists threads, memory, free disk, virtualization and
GPUs. Options and choice values this computer cannot run are greyed out with the shortfall and the reason; below the
setup's minimum the whole form, Set up and Start are greyed out. See [hardware-gating.md](hardware-gating.md).

**Open an existing setup.** When the folder already has a setup (its `.env`), Open fills the form with that setup's
role, node name, gateway id, public host, models, hardware profile and (for a node) gateway address and pin, read
back from `.env`. Since 2026-11-17 it also reads back the **Website** box and its admin e-mail, the browser and
Docker-tests boxes, and the **Windows VM** with its version, memory, CPUs, disk and toolkits (on when their compose
file is in `COMPOSE_FILE`), so Set up again with Replace no longer drops the website. Change what you need, tick
**Replace the existing setup files** and press **Set up**. A node must import its join file again (the token is never
read back). Other settings show their defaults.

**Sign-ins and keys (added 2026-11-17).** Below the log, the Setup page lists what setup made for this computer:
the website's address and admin e-mail, the gateway API address, gateway id and address for nodes, the node's name and
models, the Windows VM user, and the secrets: **Website admin password**, **Gateway admin key**, **Node enrollment
token** and **Windows VM password**. A secret is masked until you press **Show** and hides again after 30 seconds or
on **Hide**; **Copy** puts it on the clipboard without showing it. The gateway's signing key and the website's data
key are listed as "never shown": nobody types them anywhere, but back up the `secrets` folder, because without the
data key the website's stored data cannot be read. A secret setup should have made but did not says "not made yet:
run Set up". The list is read again after Open and after Set up, or with **Refresh**.

**Gateway view: join files.** With the Gateway or Node and gateway role, after Set up and Start, the **Join files for
volunteers** box writes one file per volunteer: type where to save it (a new name, for example
`C:\Users\you\Documents\alice.p2pjoin`), how many hours it stays valid (1 to 720, default 24), and press **Write
join file**. Send it over a private channel; the volunteer imports it in the Node view. New nodes still wait for your
approval ([node approval](node-approval.md)).

**Gateway view: API keys.** Each person who sends prompts needs a key. In **API keys for people** type a name,
optionally a monthly token cap and the least trusted nodes their prompts may reach, and where to save the key file
(a new name, for example `C:\Users\you\Documents\alice.key`), then press **Make key**. Send the file privately; the
window never shows the key. **Refresh** lists every key with this month's tokens and requests; **Delete** asks once
and cuts that person off at once (their projects and files stay on the gateway).

**Gateway view: nodes.** Press **Refresh** in the **Nodes** box to list the nodes attached to your gateway: name
(hover for the peer id), claimed hardware, loaded models and state. **Approve** asks once, then lets the node receive
work with its current claims as limits and the trust level picked above the list; **Revoke** stops it at once.

**Gateway view: load a model on nodes** (added 2026-11-17, ported from the website's model slots, plan section 5.5
step 2). Below the node list, type the model's name (for example `llama3.2:1b`), optionally its `sha256:` digest, tick
the nodes (and, if you like, **This gateway's own Ollama**) and press **Load model**. The app asks once, then the
gateway sends each node its signed load command and waits. Each node decides for itself: it downloads only when its
own operator allows pulls and that model, and keeps the result only when the content has the signed digest. The
answer lists every target as loaded or failed with a short code (`not_approved`, `pull_failed`, `unreachable`, ...).
Large models take many minutes; the app waits up to about an hour and the gateway runs one pull at a time. Without a
digest the gateway uses its catalog's pin or the digest a node already reports; if neither exists, give the digest.

**Built-in sandbox, no Docker** (added 2026-12-06, ADR-057 NB4). On a computer without Docker, Setup shows the
**Built-in sandbox** panel (elsewhere press **Use the built-in sandbox instead of Docker**). Choose the gateway's join
file, a node name, role (`both` or `tools`), models and the local Ollama address (loopback only), press **Join**, then
**Start**. The app runs `p2psandbox` (backend `linux-native` or `windows-mxc`) and then `p2pnode` as hidden,
below-normal-priority programs from its `native-bin` folder; their files live in `builtin/` of the setup folder,
created owner-only. **Stop** ends both, and closing the app stops them too. The gateway must accept host runners
(`GATEWAY_ACCEPT_HOST_RUNNERS=true`). Since 2026-12-07 a join file for a gateway behind NAT works too: node.json
gets a `reach` block and the node dials the relays itself ([native-reach.md](native-reach.md)). Details:
[native-sandbox.md](native-sandbox.md).

**Storage and sites** (added 2026-12-26, DSV-70 and DSV-15). Lend disk space and upload within your own limits, and publish a
folder as a site on other people's computers, with a preview in your own browser first. The app runs `p2phost` from
`native-bin/` as a hidden program of below-normal priority; the settings are in `hosting/` of the setup folder, owner-only.
Steps and security: [peer-hosting.md](peer-hosting.md). The card **Limits for everything** edits the one
[limits file](../configuration/lend-limits.md) of all lending programs, and pauses them with one button.

**Shared pages** (added 2026-12-26, DSV-30 to 32). Write pages, [tables with forms](shared-tables.md) and a [canvas](shared-canvas.md) with other people, also offline; providers carry sealed copies. The page shows
all text as text, and an invite code only once. Steps and security: [shared-pages.md](shared-pages.md).

## 5. Dependencies

| Name | Version | Purpose | CVE check (2026-11-15) |
|---|---|---|---|
| tauri / tauri-build (Rust) | 2.12.5 / 2.7.4 | window and IPC | OSV.dev: none for tauri; 420 locked crates checked, see below |
| @tauri-apps/api, @tauri-apps/cli (npm) | 2.12.4 | IPC from the view; build tool | `npm audit`: 0 vulnerabilities |
| typescript | 7.0.2 | type check (dev) | `npm audit`: 0 |
| vite | 8.3.8 | builds the view (dev) | `npm audit`: 0 |
| @types/node | 22.20.5 | types for the tests (dev) | `npm audit`: 0 |
| react, react-dom | 19.3.1 | the view (R1, 2026-11-16) | `npm audit` 2026-11-16: 0 vulnerabilities; released 2026-10-14 |
| @radix-ui/react-tooltip | 1.4.1 | hover hints (positioning, focus, Escape) | `npm audit` 2026-11-16: 0; released 2026-10-12 |
| lucide-react | 1.66.0 | icons as inline SVG | `npm audit` 2026-11-16: 0; 1.66.0 (2026-10-31) chosen over the newest 1.73.0 (2 days old) |
| tailwindcss, @tailwindcss/vite | 4.3.4 | styles, built into one CSS file (dev) | `npm audit` 2026-11-16: 0; 4.3.4 (2026-11-02) chosen over 4.3.5 (10 days old) |
| @types/react, @types/react-dom | 19.3.0 | types (dev) | `npm audit` 2026-11-16: 0 |
| keyring (Rust, shell) | 4.2.0 | Account page: refresh token in the OS keychain (2026-11-23) | OSV.dev 2026-11-23: no vulnerability; three informational "unmaintained" notices on Linux (zvariant, zbus_names, zvariant_derive), see below and [desktop-account-sign-in.md](desktop-account-sign-in.md) |

JSX is compiled by Vite's own Oxc transform, so `@vitejs/plugin-react` is not used (one dependency fewer; no Fast Refresh in dev).

**Known advisories (accepted risk, Linux builds only):** Tauri's Linux GTK 3 stack locks `glib` 0.18.5
(RUSTSEC-2024-0429, an unsound `VariantStrIter` iterator, fixed in glib 0.20, which the GTK 3 bindings cannot use) and
`proc-macro-error` 1.0.4 (RUSTSEC-2024-0370, unmaintained, used at build time). The app never calls
`VariantStrIter`. CI's `cargo audit` ignores exactly these two, and [SECURITY-LOG](../SECURITY-LOG.md) records it.
Since 2026-11-23 `keyring`'s Linux Secret Service store adds `zvariant`, `zbus_names` and `zvariant_derive` 5.x
(RUSTSEC-2026-0370, -0371, -0372: unmaintained, merged into zbus 6; warnings only, no vulnerability), the same accepted
risk as the IDE. `chrono` (RUSTSEC-2026-0543, unmaintained) was already in the lock.

## 6. Limitations and known risks

* React redesign: every planned page is built (2026-11-17); the gateway's per-project version history (G5) is not; the volunteer's jobs, tokens and live load need the node to report them (plan section 4). R2 pages show one gateway replica's numbers when the gateway runs without shared state, and say so.
* R2 slice 3: **Gateway settings** saves only to this setup's `gateway-settings.env` and only settings `compose.yml` does not set; it applies on the next Start, and it never shows the running gateway's current values. **Agent runs** needs the Go gateway from 2026-11-17 (older gateways answer 404, shown as off) and does not replay a run's event log yet. Federation shows the hub's members and this gateway's own link, not yet a map or each node's direct or relay path (ADR-026).
* Container logs are read on demand (the newest lines), not streamed; the opt-in 5 s refresh reads them again.
* Every result now appears in the message bar at the top of the page, and setup and Docker output in the live log on Setup (the first view used one output box for both).
* Gateway view, phase 2: join files, node approval and API keys (with this month's use) are in the window; changing an existing key's limits, admin keys, usage history and the audit log are not yet. Approval uses the node's current claims as limits; custom limits need the admin API directly.
* Every join file carries the gateway's one shared enrollment token until the gateway has per-node tokens; node approval stays on, so a leaked file cannot add a working node by itself.
* Folder and join file are typed as paths; a file picker needs the dialog plugin, left out for now to keep no plugins.
* The live setup log shows the newest 400 lines while setup runs; Start (`up -d --wait`) still shows its output only at the end. The masking also hides long Compose container names (for example a setup probe's), which are shaped like keys.
* The pin and key in a join file are not yet checked against the live gateway before saving (plan section 7).
* The Tauri shell is not compiled in the cloud (no webkit2gtk); it builds on Windows (below). The R1 and R2 pages were checked in the real window on the PC (see Test evidence); the three R2 fixes were checked in the cloud only.
* Installers are built with `npm run tauri build` (archived run
  [installers](../../HistoryTest/runs/2026-11-17_194142Z_installers_3017a96/RUN.md)); they are unsigned until step 8.

* **Activity: what "ok" means for a job.** For `run_inference` the node answers when it accepts the job, so "ok" and
  the time are for accepting it; how the job itself ended is on the gateway's Live jobs page. A job's model is not
  shown yet (the command carries a digest, not a name).
* **Security: the isolation check takes a while.** Each probe is a new container that waits on addresses that must
  not answer; with all five probes it can take a minute. The check needs the setup's probe image (setup builds it);
  if it was removed the probe shows "could not run". The egress list is the proxy's newest 2000 log lines, so it
  starts again when the egress container is recreated.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `choose the deploy/volunteer folder of a P2P-AI release` | Type the full path of the folder that has `setup.sh` and `options.json` |
| `Docker was not found` / `Podman was not found` | Install and start Docker Desktop or Podman Desktop (for Podman: `podman machine start`) |
| `No container engine is running` | Start Docker Desktop or the podman machine, then press Open again |
| `<id>: confirm this choice first` | Press the button again and answer both questions |
| `setup.ps1: Git Bash was not found` (Windows) | `winget install --id Git.Git -e` |
| `Join-Path : Cannot process argument because the value of argument "drive" is null` after Set up (Windows) | An app from before 2026-11-16 passed setup.ps1 a `\\?\D:\...` path; update the app |
| The window shows "Hmmm... can't reach this page, 127.0.0.1 refused to connect" | The binary was built with plain `cargo build --release`, so it looks for the dev server. Build it with `npm run release` instead ([commands](../commands/desktop-app.md)); newer shells refuse to compile that way |

## 8. Test evidence

* Account page (2026-11-23): core, live sign-in against the real account service, shell and UI smoke 72 of 72; see [desktop-account-sign-in.md](desktop-account-sign-in.md#8-test-evidence) ([UI run](../../HistoryTest/runs/2026-11-23_031734Z_desktop_32f7a22/RUN.md), [live run](../../HistoryTest/runs/2026-11-23_031721Z_desktop_32f7a22/RUN.md)).

* Files and history page (2026-11-17): core `file_history.rs` tests, shell, UI smoke 66 of 66 with two new checks ([run](../../HistoryTest/runs/2026-11-17_130550Z_desktop_ac6eb53/RUN.md)); the Go node side ([run](../../HistoryTest/runs/2026-11-17_130005Z_node-go_b21c1a0/RUN.md)). Live PC check (2026-11-23): a real agent run (qwen2.5-coder:7b on the host Ollama) changed project files through the node's write tools, and the node's real `/changes` answers parsed with every kind (synced, changed, mkdir, created, moved, deleted), newest first, lines counted; a bad copy id was refused with 400 ([run](../../HistoryTest/runs/2026-11-23_032033Z_desktop_901474c/RUN.md)). Repeat it with `core/tests/file_history_live.rs`.

* Network page (2026-11-17): core `network.rs` tests, shell, UI smoke 62 of 62 with two new checks ([run](../../HistoryTest/runs/2026-11-17_125123Z_desktop_f6b2b81/RUN.md)); the node link read from the `.env` setup.sh wrote on the Windows PC, nothing dropped ([run](../../HistoryTest/runs/2026-11-17_125247Z_desktop_f6b2b81/RUN.md)). The map was checked with mocked gateway answers only.

* Connectivity page (2026-11-17): core, shell and view tests, UI smoke 54 of 54 ([run](../../HistoryTest/runs/2026-11-17_090655Z_desktop_dc53265/RUN.md)), and 58 of 58 after merging the Security page ([run](../../HistoryTest/runs/2026-11-17_091232Z_desktop_e58ac0e/RUN.md)); the NAT check with the app's exact Docker options and the real reach image on the Windows PC, 1 of 1 ([run](../../HistoryTest/runs/2026-11-17_090736Z_desktop_dc53265/RUN.md)). Not yet run in the Windows window against a running setup with a relay.

* Security page (2026-11-17): core `security.rs` tests, shell, UI smoke 56 of 56 with two new checks (mocked IPC) ([run](../../HistoryTest/runs/2026-11-17_090854Z_desktop_412d9d9/RUN.md)). Live data on the Windows PC (2026-11-17, main 9891896a, web tools in docs mode): the three probes setup chose, run with the app's arguments, each 20 checks and isolated; four real egress lines, three refused (private IP, invalid target, host not listed), all read by `security.rs` ([run](../../HistoryTest/runs/2026-11-17_124343Z_desktop_2c13468/RUN.md)). The window itself was not driven.

* Real volunteer stack on the Windows PC (2026-11-17, main 4a3de497): Sign-ins and keys (masked, Show and Hide), the website and its e-mail read back on Open, Models and Activity against a live node, 5 of 5 ([run](../../HistoryTest/runs/2026-11-17_085719Z_desktop_4a3de49-2/RUN.md)); the build ([run](../../HistoryTest/runs/2026-11-17_085719Z_desktop_4a3de49/RUN.md)).

* Sign-ins and keys and the wider .env read-back (2026-11-17): core, shell, UI smoke 52 of 52 ([run](../../HistoryTest/runs/2026-11-17_084109Z_desktop_63c480c/RUN.md)). Not yet run against a real setup folder on the PC.

* Admin port step 4 in the real Windows window (2026-11-17): Pause, Resume, Stop, missions off and on, idle evaluations paused and resumed, 7 of 7 against a real Go gateway over TLS ([run](../../HistoryTest/runs/2026-11-17_075711Z_desktop_b34c26b/RUN.md)); the release build it used ([run](../../HistoryTest/runs/2026-11-17_075702Z_desktop_b34c26b/RUN.md)).

* R3 Models and Activity pages (2026-11-17): core, shell and view tests, UI smoke 50 of 50 ([run](../../HistoryTest/runs/2026-11-17_071131Z_desktop_b9edb73/RUN.md)); the Go node's activity list and every Go package ([run](../../HistoryTest/runs/2026-11-17_071021Z_node-go_b9edb73/RUN.md)). Not yet run against a live node stack.

* Federation controls (cloud, 2026-11-17): core and Tauri shell fmt, clippy and tests (4 new in `federation.rs`; the shell now also builds in the cloud), 16 view tests and UI smoke 40 of 40 with the new Federation check ([run](../../HistoryTest/runs/2026-11-17_051606Z_desktop_6511d9c/RUN.md)); live against a real Go hub and a real member gateway over TLS: the member joined with the token file the app wrote, then approve, move, the refusals, leave, revoke and cluster delete all behaved as expected ([run](../../HistoryTest/runs/2026-11-17_051719Z_desktop_6511d9c/RUN.md)). PC window check in the next line.
* Federation controls (PC, 2026-11-17): build ([run](../../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e/RUN.md), partial: the source bundle lacked `deploy/volunteer`), tests re-run with it, all pass ([run](../../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e-2/RUN.md)); window check of the real app against a real hub and member gateway: cluster, token file, join, approve, move, revoke and delete all worked ([run](../../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e-3/RUN.md), partial: two UI bugs, fixed in e05a099; smoke after the fix [run](../../HistoryTest/runs/2026-11-17_062005Z_desktop_e05a099/RUN.md)).
* Mission and experimental controls (cloud, 2026-11-17): core and shell fmt, clippy and tests (4 new in `experimental_control.rs`), 16 view tests and UI smoke 42 of 42 with the new check ([run](../../HistoryTest/runs/2026-11-17_063744Z_desktop_31077f5/RUN.md)); live against a real Go gateway over TLS: a user key's Auto Improve mission paused, resumed and stopped by the admin switch, the refusals as plain messages, idle evaluations paused and resumed ([run](../../HistoryTest/runs/2026-11-17_063801Z_desktop_31077f5/RUN.md)). A real completion dossier was not run live (it needs an Autopilot mission with code execution). Not yet run in the PC window.
* Load a model on nodes (cloud, 2026-11-17): core fmt, clippy and every Rust test (3 new in `control`), 16 view tests, build and UI smoke 38 of 38 with the new Load a model check ([run](../../HistoryTest/runs/2026-11-17_033148Z_desktop_3cf6514/RUN.md)); `pull_model` against a real Go gateway over TLS with a fake Ollama: a 14 s pull returned (past the old 10 s limit), a failed pull's 502 was read with its result, a second pull got the "another pull" message, 3 of 3 ([run](../../HistoryTest/runs/2026-11-17_033252Z_desktop_3cf6514/RUN.md)). An earlier record of the first is **invalid** (a fmt failure skipped the core part) ([run](../../HistoryTest/runs/2026-11-17_033123Z_desktop_3064ea8/RUN.md)). Not yet run on the PC or with a real attached node.
* Agent runs and Save to this setup (cloud, 2026-11-17): core fmt, clippy and 54 Rust tests (6 new in `gwsettings.rs`) ([run](../../HistoryTest/runs/2026-11-17_020203Z_desktop_c226d6f/RUN.md)); view tests 15, build, `npm audit` 0, UI smoke 32 of 32 with the saved list, a refused save, a good save and Remove ([run](../../HistoryTest/runs/2026-11-17_020224Z_desktop_c226d6f/RUN.md)); Go gateway suite with `TestAdminAgentRunsList` ([run](../../HistoryTest/runs/2026-11-17_020245Z_gateway_c226d6f/RUN.md)); Compose loads `gateway-settings.env` and keeps its own values on top ([run](../../HistoryTest/runs/2026-11-17_020446Z_volunteer_c226d6f/RUN.md)). PC real window check with dk14, 5 of 5: save, refusal of a Compose-managed setting, Start, the running gateway's environment, Remove ([run](../../HistoryTest/runs/2026-11-17_022200Z_desktop_d7f1d7f/RUN.md)); the first try with dk13 found that the gateway judged one setting alone, fixed with the validate overlay ([Go run](../../HistoryTest/runs/2026-11-17_021606Z_gateway_d7f1d7f/RUN.md)).
* React redesign R1 (cloud, 2026-11-16): type check, 10 view tests, build, `npm audit` ([run](../../HistoryTest/runs/2026-11-16_162202Z_desktop_80a7335/RUN.md)), and the UI smoke test, 20 of 20 in light and dark under the app's CSP with a mocked IPC layer, with screenshots ([run](../../HistoryTest/runs/2026-11-16_162218Z_desktop_80a7335/RUN.md)). On the PC (2026-11-16): full build with every check and the release exe ([run](../../HistoryTest/runs/2026-11-16_162414Z_desktop_93ba9bd/RUN.md)), and the real window checked path by path, 7 of 7 ([run](../../HistoryTest/runs/2026-11-16_164000Z_desktop_93ba9bd/RUN.md)).
* R2 slice 3 (cloud, 2026-11-17): core fmt, clippy and 47 Rust tests (8 new in `insight.rs`) ([run](../../HistoryTest/runs/2026-11-17_004444Z_desktop_32443b5/RUN.md)); view tests 15, build, `npm audit` 0 and UI smoke 32 of 32 with screenshots of the five new pages ([run](../../HistoryTest/runs/2026-11-17_004454Z_desktop_32443b5/RUN.md)). On the PC: full build, clippy, 51 Rust tests and the release exe ([run](../../HistoryTest/runs/2026-11-17_004554Z_desktop_32443b5/RUN.md)); real window check pending.
* R2 real window check on the PC (2026-11-17): every R2 page against a real gateway started from the app, 18 of 21 steps passed; three findings (Home not refreshed after header Start, header buttons wrapping, Why this node? wording with no nodes) fixed in 02be839e ([window run](../../HistoryTest/runs/2026-11-17_013300Z_desktop_32443b5/RUN.md), [UI smoke 32 of 32 after the fixes](../../HistoryTest/runs/2026-11-17_013706Z_desktop_02be839/RUN.md)).
* React redesign R2 (cloud, 2026-11-16): core fmt, clippy and 33 tests (5 new), view type check, 15 tests (5 new), build and `npm audit` 0 ([run](../../HistoryTest/runs/2026-11-16_225735Z_desktop_cfaf0c2/RUN.md)); UI smoke test 26 of 26 in light and dark, with screenshots of the new pages ([run](../../HistoryTest/runs/2026-11-16_225735Z_desktop_cfaf0c2-2/RUN.md)). On the PC: full build, core and shell clippy, 33 core tests, 4 shell tests and the release exe ([run](../../HistoryTest/runs/2026-11-16_225603Z_desktop_cfaf0c2/RUN.md)); real window check pending. PC build of all R2 so far with main merged: clippy, 43 Rust tests, release exe ([run](../../HistoryTest/runs/2026-11-17_002838Z_desktop_b6434c1/RUN.md)). Slice 2 (Toolkit calls, Model catalog), cloud: core 35 tests, Edit limits: core 36 tests, UI smoke 30 of 30 ([run](../../HistoryTest/runs/2026-11-17_002559Z_desktop_6c76892/RUN.md)); gateway route: 775 Go tests ([run](../../HistoryTest/runs/2026-11-17_002559Z_gateway_6c76892/RUN.md)). Slice 2: UI smoke 28 of 28 ([run](../../HistoryTest/runs/2026-11-16_230702Z_desktop_aa2a4a6/RUN.md)).
* Open an existing setup: [2026-11-16_075154Z_desktop_29da40f](../../HistoryTest/runs/2026-11-16_075154Z_desktop_29da40f/RUN.md), **pass**: the form switched to the setup's role (Gateway) and showed its public host; Show command matched. Cloud: [2026-11-16_075155Z_desktop_29da40f](../../HistoryTest/runs/2026-11-16_075155Z_desktop_29da40f/RUN.md).
* Check this computer: [2026-11-16_144948Z_desktop_e7d43f8](../../HistoryTest/runs/2026-11-16_144948Z_desktop_e7d43f8/RUN.md), **pass**: the line read Docker 29.9.2 and Ollama 0.40.16, as `docker version` and `/api/version` said. Cloud: [2026-11-16_144953Z_desktop_e7d43f8](../../HistoryTest/runs/2026-11-16_144953Z_desktop_e7d43f8/RUN.md).
* Live setup log: [2026-11-16_070951Z_desktop_fdc4338](../../HistoryTest/runs/2026-11-16_070951Z_desktop_fdc4338/RUN.md), **pass**. Set up was pressed in the window on Windows for the first time: it failed at once (a `\\?\` path for setup.ps1), was fixed, then ran with its log streaming in and following the newest line, without a console window, exit 0. Cloud: [2026-11-16_070951Z_desktop_fdc4338-2](../../HistoryTest/runs/2026-11-16_070951Z_desktop_fdc4338-2/RUN.md).
* Gateway view, API keys: [2026-11-16_062723Z_desktop_91738de](../../HistoryTest/runs/2026-11-16_062723Z_desktop_91738de/RUN.md), **pass**. On the PC, against a real gateway: a key made in the window worked (HTTP 200), was listed with its cap and trust level, and after Delete was refused (401); an existing file name was refused without making a key. Core and view: [2026-11-16_062728Z_desktop_a6fbd52](../../HistoryTest/runs/2026-11-16_062728Z_desktop_a6fbd52/RUN.md).
* Gateway view, node approval: [2026-11-16_025900Z_desktop_805747e](../../HistoryTest/runs/2026-11-16_025900Z_desktop_805747e/RUN.md), **pass**. On the PC, a node with a mock Ollama joined a real gateway over the LAN. In the window it was listed as waiting, approved after the confirmation (then routed), and revoked. Core tests: [2026-11-16_030212Z_desktop_805747e](../../HistoryTest/runs/2026-11-16_030212Z_desktop_805747e/RUN.md).
* Gateway view, join files: [2026-11-16_024900Z_desktop_5a1cb4b](../../HistoryTest/runs/2026-11-16_024900Z_desktop_5a1cb4b/RUN.md) partial. A real gateway on the PC; the file written in the window matched the gateway's own pin, key, token and CA, and importing it in the Node view filled every join setting. One view bug: hidden sections still showed. Fixed and checked in [2026-11-16_025700Z_desktop_a5008be](../../HistoryTest/runs/2026-11-16_025700Z_desktop_a5008be/RUN.md), **pass**.
* [2026-11-15_213500Z_desktop_5f06881](../../HistoryTest/runs/2026-11-15_213500Z_desktop_5f06881/RUN.md): **pass**. First use of the window on the PC after two fixes ([212700Z](../../HistoryTest/runs/2026-11-15_212700Z_desktop_200686a/RUN.md) fail: dev-server window; [212900Z](../../HistoryTest/runs/2026-11-15_212900Z_desktop_1180e96/RUN.md) partial).
* [2026-11-15_174208Z_desktop_852d893](../../HistoryTest/runs/2026-11-15_174208Z_desktop_852d893/RUN.md): **partial**. Type check, 6 view tests, build, `npm audit`, and the core's 13 tests
  all passed. The Tauri shell was not compiled.
* Windows PC builds (Rust 1.99.1 MSVC, Visual Studio 2026, WebView2 157):
  [2026-11-15_174441Z_desktop_210c71f](../../HistoryTest/runs/2026-11-15_174441Z_desktop_210c71f/RUN.md) **fail** (no
  `icon.ico`), [2026-11-15_175419Z_desktop_cd8828d](../../HistoryTest/runs/2026-11-15_175419Z_desktop_cd8828d/RUN.md)
  partial (one clippy finding), [2026-11-15_175837Z_desktop_200686a](../../HistoryTest/runs/2026-11-15_175837Z_desktop_200686a/RUN.md) **pass**: view checks, clippy with
  warnings as errors, shell tests 2 of 2, release build `p2p-desktop.exe` (10.7 MB), core 13 of 13.
