# Sheprd concepts for NEXUS, P2P-AI-IDE and TandemForge (SHP ids)

**Requested by:** Pheonix, 2026-12-21 ("go over and brainstorm on how we can improve nexus-engine and our
nexus-p2p-ide or tandemforge ... utilizing Sheprd ... take concepts rather than directly using source code").
**Status:** plan written 2026-12-21; first rows built in P2P-AI-IDE the same day (section 6).
**Same file in four repositories:** `nexus-engine/docs/roadmap/SHEPRD-CONCEPTS-PLAN.md` (master copy),
`nexus-p2p-ide/docs/roadmap/SHEPRD-CONCEPTS-PLAN.md`, `nexus-p2p-network/docs/roadmap/SHEPRD-CONCEPTS-PLAN.md` and
`TandemForge/docs/sheprd-concepts-plan.md`. Edit the master, then copy.

## 1. Source and licence

* Upstream: <https://github.com/sheprd-labs/sheprd> (read at the default branch on 2026-12-21, about 60 Rust crates
  and 90 design pages under `docs/`), and the launch post
  <https://pen.so/2026/12/19/sheprd-a-native-workspace-for-coding-agents/>.
* Licence: **Apache-2.0** (`LICENSE`, `NOTICE`, copyright 2026 Fabien Penso; parts adapted from Herdr, also
  Apache-2.0). Apache-2.0 would allow copying with notice, but the owner asked for **concepts, not code**. Every SHP
  row below is a clean-room design written from Sheprd's public *documentation* and behaviour. No Sheprd source file
  is copied. Credit goes in each repo's `CREDITS.md` as "ideas only".
* Sheprd depends on Zed's GPUI and on Herdr. We take neither (section 5.1 explains why).

## 2. Sheprd in one page

Sheprd is a native (Rust + GPUI) desktop workspace for running **many coding agents in parallel** (Claude Code,
Codex, Gemini, OpenCode and others through ACP or a terminal). Its six pillars and the mechanisms behind them:

| Pillar | Mechanisms worth studying (Sheprd doc) |
|---|---|
| Native and fast | GPUI renderer on Metal/Vulkan/DirectX; own terminal emulator with OSC 133 command marks and OSC 9;4 progress (`crate-map.md`) |
| Daemon-owned, never lost | herdr-core / `sheprd-acp daemon` owns PTYs and chats; the GUI is a client. **Durable turns**: after a crash the interrupted prompt and the queue come back *held for review*, with a `dispatch_uncertain` flag (`acp-durable-turns.md`) |
| Parallel by default | Git worktree per agent; **file locks**: path-scoped advisory leases, atomic multi-path claims, FIFO starvation barrier, exact wait-for-graph deadlock detection, turn-scoped locks released by a `Stop` hook (`cli.md` "File locks"); **virtual pods**: agents announce `plan PATH SYMBOL`, overlaps across worktrees and hosts are reported, `pod staged` checks the index before commit; **repository memory** shared across worktrees (`memory-plan.md`) |
| Close the review loop | Line-anchored **review notes** batched into one prompt, "send only new or edited", withdraw while queued (`review.md`); **browser annotate**: pick element or region, selector + snippet + screenshot go to the agent; a page may queue a `send(summary, data)` result (300 chars / 8 KB caps) (`browser.md`); **turn checkpoints** as hidden Git refs incl. untracked files, newest 50 per branch, restore saves the current state first (`review.md`); **rewind** and **fork into a worktree** (`acp-rewind.md`, `acp-isolated-forks.md`); PR checks and external review services over an MCP review protocol |
| One workspace, every machine | SSH, WSL, cloud boxes, VMs, phones in one fleet; LAN, Tailscale or E2E relays (hybrid Noise IKpsk2 + ML-KEM-768); **Teleport** a worktree with unpushed commits; **Smart Dispatch** finds capacity; **machine broker** with exclusive driver leases and a priority queue *Human > Agent > Automation*, human take-over, emergency disconnect, read-only watchers (`machine-broker-plan.md`) |
| Programmable and inspectable | Sandboxed Luau **mods** (UI described as plain tables, drawn in the app theme, 64 files / 256 KiB each); deterministic **automations** with token and time caps, approval per script revision, last 50 run records, secret-filtered logs (`automations.md`); **event stream** with an `INSTANCE:SEQ` cursor and `wait` commands; nearly every feature on the `sheprd` CLI and MCP |

Other ideas found while reading: **task budgets** (turns / tokens / seconds, pause, extend, child chats inherit the
root's ledger) (`acp-budgets.md`); **quota failover** that only *proposes* switching provider after a real
usage-limit error and never resubmits tool calls (`acp-quota-failover.md`); **Traces**, a redacted FTS5 index of agent
session files answering "which session edited this file" (`traces.md`); **coordinator bots** with `SOUL.md`,
`MEMORY.md`, work items, one-shot waits and nightly "dreaming" (`bots-v2-plan.md`); a **local merge queue** that
assembles offered commits into a replaceable "future branch" and runs one check per group, with measured baselines
(`queue-plan.md`, `queue-implementation.md`); **chat rail** panels such as `rail run -- cargo test` that parse test
counts live (`cli.md`); **demo mode**, a scripted fake core with a journal of what requests *would* have done
(`demo-mode-plan.md`); **secret vault injection** into a `0600` file that never enters the model context.

## 3. What we already have (so we grow on it, not beside it)

| Sheprd idea | Closest existing piece (verified 2026-12-21) | Gap |
|---|---|---|
| Daemon owns sessions | engine `claude-rust/core/src/supervisor.rs`, `coord.rs` store; IDE `long_run.rs` | Develop threads and `nexus` agent turns do not survive the desktop closing; no held-for-review recovery |
| File locks | IDE `core/src/workspace_lock.rs` (one window's lease on a folder) | No per-path locks between *agents*; no deadlock detection |
| Checkpoints | IDE `mission_snapshot.rs` (file contents of one mission), `edit_hunks.rs` (undo after accept) | No per-turn, whole-tree, cheap Git-ref checkpoints; no diff between two checkpoints |
| Review notes | IDE per-hunk accept (`edit_hunks.rs`); engine Develop diff cards (DEV-19) | No line notes batched into one prompt |
| Browser annotate | engine `nexus-browse` native browser agent (NTI-10) | No person-to-agent annotation path |
| Test rail | IDE `core/src/testparse.rs`; engine Develop side panels | No live per-run rail fed by a wrapped command |
| Budgets | engine `work_loop.rs` budgets; TandemForge `crates/core/src/missions.rs` | One ledger per root task across delegated children is missing |
| Coordinator / bots | engine `coord.rs` (CWF), held tool calls (NTI-86), experience memory (LRN) | No nightly consolidation pass; no one-shot waits |
| Fleet, teleport | `nexus-swarm` (QUIC, STUN, relay), post-quantum TLS (NTI-92), P2P-AI dev-orchestrator slots (IDE `dev_orch.rs`) | No "move this worktree to that machine" job; no person-first machine lease queue |
| Automations | engine `schedule.rs`, Develop checks bound to SHA-256 of argv + workdir | No scripted multi-step automations with explicit caps and per-revision approval |
| Traces | engine `usage.rs`, credits ledger | No searchable index of agent sessions and the files they edited |
| Merge queue | owner rule "prove CI locally before push" (ci-local-replay) | Each thread replays CI alone; no shared future branch |

## 4. Rows

Status key: `[ ]` open, `[~]` partial, `[x]` done with archived test evidence. Repo: **E** nexus-engine (Desktop,
Develop, `nexus` CLI), **I** nexus-p2p-ide, **T** TandemForge, **N** nexus-p2p-network (its own rows: section 4.7). Rank: A = build first
(large win, small risk), B = next, C = later or needs an owner decision.

### 4.1 Parallel agents without collisions
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-1 | A | I, then E, T | **Agent path locks.** Path-scoped advisory leases (a path conflicts with itself and its component-prefix ancestors only: `src/foo` vs `src/foobar` do not conflict), atomic multi-path claim, idle expiry (15 min default), FIFO waiters so a big claim is not starved, **exact wait-for-graph cycle check** that refuses a deadlocking wait at once, turn-scoped locks released at turn end, force-unlock only by the person. Agent tools check the lock before each write | [~] I built incl. UI 2026-12-22 (Path locks panel, person-only force unlock; the chat agent claims before each proposal and on Accept, releases at turn end); E, T open |
| SHP-2 | A | I, E | **Turn checkpoints as hidden Git refs** (`refs/nexus/checkpoints/<branch>/<n>`): a temporary index captures tracked + untracked non-ignored files without touching the person's index; newest 50 per branch; diff between two; restore saves the current state first and refuses during merge/rebase | [~] I built incl. UI 2026-12-22 (Checkpoints in Source Control; automatic checkpoints around agent turns, opt-in per folder; likely secrets left out, restore never touches an unsaved file); E open |
| SHP-3 | B | I, E | **Agent worktrees.** "New worktree for this agent / mission" (git worktree add under the app's data folder, never inside the repo), one branch per agent, cleanup on finish; Develop threads and IDE missions can each own one | [~] I built incl. UI 2026-12-22 (Source Control > Agent worktrees; removal only after a report and a second click); Missions wiring and E open |
| SHP-4 | B | I, E | **Overlap reports ("pods").** Each agent announces `plan PATH [SYMBOL]`; the store reports other agents (other worktrees, and via swarm other machines) touching the same path or symbol; `staged` check before commit. Hint only, never permission | [~] I built incl. UI 2026-12-22 (plans shared by a repository's worktrees, staged check, chat agent announces its proposed paths); other machines over swarm, Missions and E open |
| SHP-5 | B | E, I | **Repository memory shared across worktrees.** Markdown is the source of truth, SQLite FTS index rebuildable; scoped reads (an unscoped query is refused); `MEMORY.md` injected with its own character budget and per-turn recall with a *separate* budget (Sheprd's notes on Moltis's bug: recall pushed out by a long MEMORY.md). Reuse catdb / NXDB as the index | [~] I built incl. UI 2026-12-22 (Agent workspace > Repository memory; notes shared by all worktrees; assistant use off by default, two separate budgets, propose-then-accept; keyword index rebuilt in memory from the Markdown, no SQLite); E half, plain chat and Missions open |

### 4.2 Review loop
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-6 | A | I, E, T | **Line-anchored review notes → one prompt.** Notes on diff lines or files, numbered; "Send to agent" builds one prompt (`path:line`, the quoted line, the note); send only new/edited notes; withdraw while the agent is busy; never typed into an agent that is asking the person a question | [~] I built incl. UI 2026-12-22 (notes beside every diff, prompt into the chat box or Copy) |
| SHP-7 | B | E | **Annotate a page for the agent** in the native browser (NTI-10): pick element / region, selector path + text + short HTML snippet + crop; a local page may queue a result for its agent (one-line summary ≤300 chars, data ≤8 KB), sent only when the person presses Send | [ ] |
| SHP-8 | B | I, E | **Test rail.** `nexus rail run -- <cmd>` (and the IDE Run panel) streams per-test pass/fail into a side panel using the existing `testparse.rs` parsers; exit status is the command's | [~] I built 2026-12-22 (Run and test side panel, `docs/features/test-rail.md` in nexus-p2p-ide); E (`nexus rail`) open |
| SHP-9 | B | E, I | **Rewind and fork.** Rewind a stopped chat to before a prompt (conversation and, optionally, files via SHP-2 checkpoints, with typed confirmation); fork from a response into a new worktree (SHP-3) with a reviewed excerpt, never replaying tool calls | [~] I built incl. UI 2026-12-22 (Rewind and Fork in Agent chat; files only through the turn's start checkpoint with typed `rewind files`; fork excerpt is reviewed text, 32 KiB cap, no tool replay; removed messages kept for the session); E open |
| SHP-10 | C | E | **Review service over MCP.** Expose the Quality hub (QAH) as a review service an agent or another app can call, and accept external review findings into the Develop rail | [ ] |

### 4.3 Sessions that survive
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-11 | B | E | **Durable turns.** Journal each agent turn and queue (prompt, attachment paths, origin) before dispatch; after a crash everything recovered is **held for review**, with `dispatch_uncertain` set when a send may already have happened. Fits held tool calls (NTI-86) | [ ] |
| SHP-12 | C | E | **Session daemon.** Move Develop work loops and `nexus` agent sessions into a per-user daemon (`supervisor.rs` grows a session role) so closing the desktop does not stop agents; the desktop and IDE become clients | [ ] |
| SHP-13 | B | E, I | **Event stream with cursors.** `INSTANCE:SEQ` cursors and `wait` commands over the coord / Develop stores so scripts and agents never poll (matches the owner's no-poll rule) | [ ] |

### 4.4 Budgets, usage and failover
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-14 | A | E, T, I | **Task budgets with one root ledger.** turns / tokens / seconds; reserve a turn before dispatch, return it if delivery is refused; pause, resume, extend; delegated child agents inherit the root's ledger | [~] I built incl. UI 2026-12-22 (Budget bar in Agent chat; reserve/release/settle in core `agent_turn.rs`, tested against a fake gateway; tokens estimated); Missions, plain chat, E, T open |
| SHP-15 | B | E | **Proposed provider failover.** When a provider returns a real usage-limit error (typed, not text-matched), offer "switch and share context with X" or "stay"; queued prompts stay held; tool calls never resubmitted. router9 keeps its automatic gateway fallback; this is for agent chats | [ ] |
| SHP-16 | B | E | **Traces.** Redacted FTS index of agent sessions (NEXUS's own, and opt-in Claude Code / Codex session files) with "which session edited this file", per-day activity and receipts export | [ ] |

### 4.5 Fleet and machines
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-17 | A | E, N | **Person-first machine lease queue.** Exclusive driver lease on a machine (the owner's PC, a browser broker session, a VM) with priority Human > Agent > Automation, immediate human take-over, emergency disconnect, read-only watchers. This is the PC run queue the coordinator does by hand today | [~] N built 2026-12-22 (SHP-N5, gateway coordinator queues) |
| SHP-18 | B | E, I, N | **Teleport a worktree** (unpushed commits + uncommitted changes, secret-scanned) to another machine over `nexus-swarm`; **smart dispatch** picks the machine from free capacity (dev-orchestrator slots) | [~] N built 2026-12-22 (SHP-N7 below): a checkout moves between two machines of a fleet, in Go, over the reach tunnel or as a signed file. Open: E (a button in the app), I (`nexus-swarm` as the way), smart dispatch (SHP-N6 only ranks the machines so far) |
| SHP-19 | C | E | **Needs-you overview across machines**: agents waiting first, then running, then done; answer from the row; snooze a busy chat until it asks a question; generic notifications by default (no text on lock screens) | [ ] |

### 4.6 Programmable and inspectable
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| SHP-20 | B | E, T | **Capped automations.** Declarative steps (pull, run check, start agent with prompt) with required token and time caps, approval bound to the SHA-256 of the script revision (same idea as Develop checks), last 50 run records, secret-filtered logs. Start declarative (TOML/JSON, no interpreter); an embedded sandboxed language only if declarative proves too small (owner decision) | [ ] |
| SHP-21 | C | E | **Declarative UI mods.** A folder of JSON describing status items, side panels and palette commands, drawn in the app theme; no code runs; size caps. Same panel JSON as SHP-8 rails | [ ] |
| SHP-22 | B | E | **One command catalog.** One table generates the CLI subcommands, MCP tools and palette entries, so every Develop / coord action is reachable from all three | [ ] |
| SHP-23 | C | E, I, T | **Demo mode** with a scripted fake backend and a journal of what would have happened; used by the click-through screenshot harnesses and the public site | [ ] |
| SHP-24 | B | E | **Local merge queue for many threads.** Threads *offer* commits; a private checkout assembles a replaceable future branch and runs the local CI replay once per group; failures go back to the thread that caused them. Directly serves the owner's "prove CI locally before push" rule | [ ] |
| SHP-25 | B | E | **Nightly consolidation ("dreaming")** for coordinator memory: summarise the day's notes and lessons (LRN) into proposals the person approves | [ ] |

### 4.7 nexus-p2p-network: "one workspace, every machine" (added 2026-12-21 at the owner's request)

Sheprd's fleet pillar, read from `fleet-v2-plan.md`, `relay-plan.md`, `public-relays-plan.md`,
`relay-security-roadmap.md`, `machine-broker-plan.md`, `remote-machines-plan.md`, `hosts-without-ssh-plan.md`,
`remote-control-plan.md`, `apns-relay-plan.md`, `session-sharing-plan.md` and `self-hosted-runners.md`. The network
already has most of the transport (verified 2026-12-21 in `docs/features/`): NAT traversal, reach rendezvous and
port mapping, turn relay, P2P-AI STUNs, LAN discovery, node pairing, shared leases (`shared_leases.go`), coordinator
queues, gateway replicas with the signed Redis relay, node workspace sync, sandbox sessions, remote hands, federation.
What Sheprd adds is a **personal fleet** layer on top: "my machines" as one workspace, with the person first.

| Id | Rank | Row | Builds on | Status |
|---|---|---|---|---|
| SHP-N1 | A | **My fleet: a signed membership log.** Each of a person's machines and phones signs add / remove / label operations with its node key; every machine keeps the log; removals win and travel first (a stolen laptop is cut off even while other parts are down); whoever carries the log (gateway, relay, LAN) can delay it but never forge or reorder it. Device labels (`work`, `personal`) filter every fleet view | node keys, contributor accounts with MFA, node approval | [~] built 2026-12-22: library `internal/fleet` + gateway carrier `fleet_log.go` (`GATEWAY_FLEET_LOG`, `/v1/fleet/log`, `/v1/fleet/devices`) + node signer `p2pnode --fleet-op` (`internal/fleet` copy, `fleet_sign.go`, shared vector) + node keeper (`internal/fleet/keeper.go`, `fleet_keep.go`: every Go node keeps a verified copy, no rollback, removals fetched and applied first, forged / cut / foreign carrier answers refused with fixed audit words; `--fleet-op devices\|sync\|keep`) + machine-to-machine exchange with no gateway over a reach port forward (`--fleet-op serve`, `fleet_peer.go`). Open: desktop and phone signers (other repositories), the Python node, automatic LAN gossip (missing: a LAN transport that proves both devices' keys, a way to find a member's address without a gateway or relay, a dial schedule), the keeper inside the node's main loop, Windows run (SHP-PC-N1), `serve` through a real relay end to end (nexus-p2p-network `docs/features/fleet-membership-log.md`) |
| SHP-N2 | A | **Dial allow-list on the relay.** A node registers with the relay under the SHA-256 of its key and gives the relay the public keys of the devices allowed to dial it; any other dialer hears "offline", exactly as if the node were not there. Revoking a device ends its sessions at once. No accounts on the relay, memory-only state, per-address / per-route / bandwidth / idle-time caps, metrics with no address or payload | turn relay, reach rendezvous | [x] built 2026-12-22 in the Go relay (`internal/reach/relayallow.go`, opt-in `p2preach relay --dial-allow-list on`); see `docs/features/relay-dial-allow-list.md`. Also in the gateway's volunteer relay (`GATEWAY_REACH_RELAY_DIAL_ALLOWLIST`) and in-process agent (`GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE`), and `p2preach serve --dial-allow-fleet` takes the SHP-N1 log. Device-key dialing in the Go node and p2pegress since SHP-N4. Open: the Python node, direct paths |
| SHP-N3 | B | **End-to-end tunnel inside relayed streams with a post-quantum hybrid handshake** (X25519 + ML-KEM-768, FIPS 203) so the relay only ever sees ciphertext; TLS to the relay protects metadata only. Use a vetted library (rustls/aws-lc-rs hybrid groups already chosen in NTI-92), never our own Noise implementation | NTI-92 nexus-tls, post-quantum .nxu v2 | [~] built 2026-12-22 in Go (`internal/reach/keyexchange.go`, `tlshello.go`, `watchconn.go`). Correction of the row: the end-to-end tunnel was there already (the node's own TLS runs inside the relay's streams) and Go's `crypto/tls` offers X25519MLKEM768 by default since Go 1.24, so no rustls was needed; missing were a name for it, a report, a check and a proof. Now: one place sets it (`SessionTLS`), every session is named in logs, `forwards list` and the node's `/status`, `--require-post-quantum on\|off` (default off) refuses a classical one on both ends, relayed and direct (`p2preach`, Go node, `p2pegress`, gateway agent), and tests with a recording relay show ciphertext only on the plain relay, the allow-list relay and a port forward; see `docs/features/reach-post-quantum.md`. Open: a program without TLS behind `p2preach dial` is still readable by the relay while the switch is off (the log says `unknown`); the desktop app does not show the word; identity keys stay classical (no FIPS 204/205 signatures); the Python node (deprecated) cannot show or require it; Windows by hand (SHP-PC-N3; its Go tests ran on GitHub's Windows machine without a failure) |
| SHP-N4 | B | **Signed relay directory with pinned certificates.** One signed `relays.json`; a node listens on every relay it knows, a dialer dials the *target's* relays (relays never forward to each other); a relay whose certificate does not match its pin is refused; people can replace the public list with their own relays | decentralized directory, signed gateway adverts | [x] built 2026-12-22 in `p2preach` (`internal/reach/relaylist.go`, `relaymulti.go`; `relays keygen/pin/sign/show`, `serve`/`dial --relays-file`); see `docs/features/relay-directory.md`. The Go node and p2pegress can dial with a device key. Open: the list in the gateway agent, node.json and p2pegress; fetching it over HTTPS |
| SHP-N5 | A | **Person-first machine leases.** Extend shared leases with priority classes Human > Agent > Automation, immediate human take-over, emergency disconnect, read-only watchers and a visible wait queue. Applies to remote hands, sandbox sessions, borrowed GPUs and the owner's PC test queue (SHP-17) | `shared_leases.go`, embodied remote-hands scopes, coordinator queues | [x] built 2026-12-22 on coordinator queues (`coord_priority.go`) |
| SHP-N6 | B | **Smart dispatch across my fleet.** "Where should this run?" ranks my machines by free slots, hardware claims, fit card and network path, then starts the job or agent there | dev-orchestrator slots, node hardware claims, fit-card routing | [~] read-only slice built 2026-12-22 in the Go gateway: `POST /v1/fleet/dispatch` answers a live member's signed ask with its fleet's machines ranked by free slots, fit rate, session path, jobs in flight and hardware claims, plus a reason for each machine that can't take the job ([fleet-dispatch.md](../features/fleet-dispatch.md)). **Open:** (1) starting other jobs or an agent on the chosen machine (local-CI checks: SHP-N14); (2) a client on the phone and in the desktop app (`p2pnode --fleet-op dispatch` built 2026-12-26, tested against a stand-in for the gateway); (3) network path in the ranking: the gateway holds no round-trip time, relay-or-direct or LAN-or-internet fact per node (only "session on this replica or another"), so a node or reach agent would first have to report it; (4) free GPU memory right now (only the total claim is held); (5) fleet machines that are not attached to this gateway as nodes can't be ranked; (6) one nonce table per replica. Windows untested. |
| SHP-N7 | B | **Teleport a workspace between my machines.** Move a checkout with unpushed commits and uncommitted changes, secret-scanned, refusing symlinks and submodules, re-checking the source right before retiring it | node workspace sync, sync fabric | [~] built 2026-12-22 in Go (`internal/teleport`, `reach/devicetls.go`, `p2pnode --teleport-op pack\|send\|accept\|unpack\|confirm\|status`); see `docs/features/teleport-workspace.md`. A pack is a signed list, a git bundle with the commits the other machine lacks and the uncommitted files; it is made for one device key and works once. It goes through a port forward (SHP-N15) between two members of one fleet (SHP-N1), in a TLS session of its own that always has the post-quantum key exchange, or as a file. The receiver opts in; its machine makes one new folder or nothing. The old copy is looked at again and marked as moved, never deleted. Open: a screen in the desktop app and the IDE; sealed (encrypted) pack files; symlinks, submodules, LFS and SHA-256 repositories; resuming after a cut line; stashes and the staged state; the Python node; picking the machine by itself (SHP-N6); Windows and macOS (SHP-PC-N7) |
| SHP-N8 | B | **Borrow a sandbox or VM on another of my machines** with the same claim commands as a local one, when the local slots are full | sandbox sessions, native sandbox, container engines | [~] sandbox half built 2027-01-02 in Go (`internal/fleetci/box.go`, `boxnet.go`, `p2pnode --box-op claim\|run\|release\|list\|lend`); see `docs/features/fleet-borrow-box.md`. Own box first, then another machine of the fleet; off by default, borrowers and programs listed by the owner; Linux lends. Open: virtual machines and container engines, picking the machine by itself, terminal and long-running processes, two physical machines, Windows and macOS (SHP-PC-N8) |
| SHP-N9 | B | **Phone and browser remote control.** Pair with a code both sides confirm (dual approval); follow agents, answer their questions and approvals from the phone; push notifications sealed end to end through a push relay that sees nothing, "generic" (no text on the lock screen) by default; pushing code or opening PRs needs the host's opt-in | P2P-AI-Web, mutual opt-in handshake, held tool calls | [~] first slice built 2027-01-02 in the gateway (`remote_control.go`, `GATEWAY_REMOTE_CONTROL` off by default) and Go client (`p2pai remote`): dual-confirmed pairing, `/remote` page that lists the key's agent runs and approves or rejects held calls, revoke; project file writes only unless the host passes `--allow-publish`. Open: push notifications (none sent), free-text questions (agent runs have no such tool), steering runs and reading their events, persistence across restart and replicas, web and desktop app UI, Compose pass-through. Not verified: a real phone, Safari / Firefox, real HTTPS certificate or TLS proxy, Redis, Windows, macOS (`docs/features/remote-control.md`; runs: [gateway 121954Z](../../HistoryTest/runs/2027-01-02_121954Z_gateway_cc89d46/RUN.md), [client-go 122424Z](../../HistoryTest/runs/2027-01-02_122424Z_client-go_cc89d46/RUN.md), [gateway 122426Z](../../HistoryTest/runs/2027-01-02_122426Z_gateway_cc89d46/RUN.md), [remote-e2e 122545Z](../../HistoryTest/runs/2027-01-02_122545Z_remote-e2e_cc89d46/RUN.md)) |
| SHP-N10 | C | **Typed host API when SSH is off.** A host whose SSH is disabled by policy is still reachable for chats, terminals and files through the node's authenticated API over the relay; SSH stays first when it answers. Treat this as equal to SSH access in the threat model | node command envelopes, node workspace tools | [~] built 2026-12-26 in Go (`internal/hostapi`, `p2pnode --host-op serve\|sessions\|end\|can\|ls\|get\|put\|chats\|chat\|terminal`); see `docs/features/fleet-host-access.md`. Open: sending a message to an agent; a terminal of a Windows or macOS machine; a screen in the desktop app and the IDE; Windows and macOS runs (SHP-PC-N10) |
| SHP-N11 | B | **Fleet-wide traces and usage.** Agent session index and token / credit usage replicated across my machines, bound to the host id proven in the authenticated handshake (never by host name), filterable by device label | contributor credits, receipt log verifier | [~] built 2026-12-26 in the Go node (`internal/fleetview`, `internal/node/fleet_usage.go`, config `fleet_usage_file`, `p2pnode --view-op usage-show\|usage-sync\|serve`); see `docs/features/fleet-views.md`. The node counts model jobs and tokens per day and model and its agent loops; a record belongs to the key proven in the session, a machine sends only its own, merging is order free, a removed machine is marked and out of the totals; filters by label, day and model. Open: credits (only the gateway knows them); embedding, media and sandbox sessions; the Python node; a screen in the app and the IDE; Windows and macOS (SHP-PC-N11) |
| SHP-N12 | C | **Shared workspace layout per node.** One small document per node (bounded size and counts) listing its workspaces and agent tabs, so every client of that node shows the same ones | node manager, projects and workspaces | [~] built 2026-12-26 in the Go node (`internal/fleetview`, `p2pnode --view-op layout-show\|layout-set\|layout-remove\|layout-put\|layout-watch\|serve`); see `docs/features/fleet-views.md`. Id, short title and state only, no path passes; compare-and-swap changes under a file lock, also for another machine of the fleet when it allows that. Open: the desktop app and the IDE read and write it; push instead of asking every few seconds; Windows and macOS (SHP-PC-N11) |
| SHP-N13 | C | **Read-only session sharing.** A live link or a fixed snapshot of an agent conversation for a guest, end-to-end encrypted, admission per guest, revocable | settings-shares relay, turn relay | [~] built 2026-12-26 in Go (`internal/convshare`, `internal/convo`, `p2pnode --share-op prepare\|start\|list\|revoke\|view\|guest-key`); see `docs/features/session-sharing.md`. Open: a button in the IDE (nexus-p2p-ide), Windows and macOS runs (SHP-PC-N13) |
| SHP-N14 | B | **My fleet as local CI runners.** Idle machines of my fleet take queued local-CI replay jobs (the owner's "prove CI locally before push" rule) and the SHP-24 merge-queue groups, with per-job caps and results signed by the runner | local CI, gateway scheduler, foreman run grants | [~] N built 2026-12-26 in Go (`internal/fleetci`, `p2pnode --ci-op offer\|run\|list\|fetch\|cancel\|verify`); see `docs/features/fleet-ci-runners.md`. Off by default; the runner's owner writes the allow-list; the commit travels as a teleport pack (SHP-N7) over a port forward (SHP-N15) between members of one fleet (SHP-N1); limits on time, output, disk, processes and queue; signed result for one ask; a named machine or the first of the ranking (SHP-N6). Open: the SHP-24 merge-queue groups; a button in the app; commit statuses and a link to `scripts/local_ci.py`; a container mode; "idle" is a free place and low priority, not an unused keyboard; Windows and macOS (SHP-PC-N14) |
| SHP-N15 | C | **Forward a listening port** of a remote agent's dev server to my machine over the tunnel, loopback only, opt-in per port, shown in the UI with who opened it | reach portmap, egress proxy | [~] built 2026-12-22 in the Go agent (`internal/reach/portforward.go`, `portforwardadmin.go`; `p2preach serve --port-forward-ports`, `p2preach forward`, `p2preach forwards list\|close`); see `docs/features/reach-port-forward.md`. For the services of `p2pnode` the way opens by itself since 2026-12-26 (`--relays-file`, `docs/features/fleet-way.md`). Open: a UI that shows the list (the data is `forwards list --json`), the gateway's in-process agent, the Python node and p2pegress, per-device caps, UDP, changing the port list without a restart, Windows (SHP-PC-N15) |

Network-side decisions: SHP-N1/N2/N5 first (they turn existing transport into a safe personal fleet); keep every
relay blind and stateless; never add a relay path that bypasses the existing node approval and grants; Offline Mode
(on by default) keeps all of section 4.7 off until the person turns the network on.

## 5. Decisions taken (owner standing rule: go with the recommended option)

1. **Keep Tauri + webview, do not port to GPUI** (recommended). Our UI is shared React (`claude-ui`) across
   Desktop and IDE; a GPUI rewrite would fork it. Revisit only for a terminal-heavy view if a measured frame-time or
   memory problem appears (owner's Speed/Accuracy/Usage triangle).
2. **No Luau interpreter now.** SHP-20/21 start declarative; an interpreter is a new dependency and attack surface
   (CWE-94). Revisit with measurements.
3. **Concepts only, clean room.** No Sheprd file is copied; Apache-2.0 credited as ideas in `CREDITS.md`.
4. **Locks and pods are hints for cooperating agents, not a security boundary.** Writes still go through the
   existing workspace confinement and approvals.

## 6. Build log

* 2026-12-21: SHP-1 core (`core/src/agent_locks.rs`) and SHP-2 core (`core/src/checkpoints.rs`) built in
  nexus-p2p-ide with tests; see that repo's `docs/features/agent-path-locks.md`,
  `docs/features/turn-checkpoints.md` and `HistoryTest/`. UI wiring and the engine/TandemForge ports stay open.
* 2026-12-22: SHP-6 review notes (`core/src/review_notes.rs`) and SHP-14 task budgets (`core/src/budgets.rs`) built in
  nexus-p2p-ide core; SHP-N5 person-first machine leases built in nexus-p2p-network (`coord_priority.go`: classes,
  take-over, emergency disconnect, watchers), which is the network half of SHP-17.
* 2026-12-22: SHP-1, SHP-6 and SHP-14 wired into the nexus-p2p-ide app: Path locks panel in the Agent workspace with
  a person-only two-click force unlock; Review notes beside every diff (prompt into the Agent chat box, held while an
  answer runs, Copy only while an approval waits); Budget bar in Agent chat with reserve before dispatch, release on
  a refused turn, settle after, Extend/Resume by the person. Still open: IDE agent tools claiming locks and
  `may_write`, budgets for plain chat and Missions, and the engine/TandemForge ports (rows stay `[~]`). Evidence:
  nexus-p2p-ide `HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284/`.
* 2026-12-22: SHP-N2 relay dial allow-list built in nexus-p2p-network (`P2P-AI-Nodes/Go/internal/reach/relayallow.go`,
  `p2preach relay --dial-allow-list on`, `serve --dial-allow`, `dial --dialer-key-file --to-key`): route = SHA-256 of
  the node key, signed dial proofs, identical "offline" for absent and unlisted, revocation closes live sessions,
  memory-only, caps, address-free counters. Runs `2026-12-22_073928Z_reach_e2915ab`, `2026-12-22_074141Z_gateway_e2915ab`.
  Open: the Go gateway's volunteer relay and in-process agent, SHP-N1 fleet log as the list source, direct paths.
* 2026-12-22: SHP-N1 signed fleet membership log built in nexus-p2p-network as a library and gateway carrier
  (`internal/fleet`, `fleet_log.go`, off by default); node / desktop signers and gossip are the open half. Run
  `HistoryTest/runs/2026-12-22_074002Z_gateway_e0d2c34` and `2026-12-22_074911Z_gateway_e9812ab`.
* 2026-12-22: SHP-2 checkpoints wired into nexus-p2p-ide Source Control (take, compare, restore after a second click).
  Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_041814Z_ide-app_3da371a/`.
* 2026-12-22: SHP-1, SHP-2 and SHP-14 gaps closed in nexus-p2p-ide: the chat agent claims path locks (before each proposal
  and on Accept), automatic checkpoints around agent turns behind a per-folder switch (default off), and the budget hook
  moved to core and tested against an HTTP fake gateway (two counting faults fixed). Rows stay `[~]` for the engine and
  TandemForge ports and budgets of Missions and plain chat. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d/`.
* 2026-12-22: SHP-N1 node signer and SHP-N2 gateway wiring built in nexus-p2p-network. `p2pnode --fleet-op` verifies the
  log locally, shows the exact signed text, signs genesis/add/remove/label and syncs with the gateway; the rules file is
  byte-identical in both Go modules with a shared vector. The gateway's volunteer relay and in-process agent have the
  opt-in dial allow-list; `p2preach serve --dial-allow-fleet` takes its list from a verified fleet log, removals close
  sessions. Open: desktop/phone signers, gossip, node in-process device-key dialing, direct paths. Runs
  `2026-12-22_081849Z_fleet_fa66789`, `2026-12-22_082516Z_fleet_fa66789`.
* 2026-12-22: SHP-2 in nexus-p2p-ide leaves untracked likely secrets out of checkpoints (asked by hand, never automatic),
  records them, and a restore changes only files the safety checkpoint holds. Tests added for the `budget_set` and
  folder-switch fixes. An engine port should take over the same restore rule. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1/`.
* 2026-12-22: SHP-3 agent worktrees and SHP-4 overlap reports built in nexus-p2p-ide (`core/src/agent_worktrees.rs`,
  `core/src/overlap.rs`, Source Control). `scm::Repo::open` accepts linked worktrees with a two-way link check and now
  refuses a `.git` folder that sends git to settings elsewhere through `commondir`. Open: engine ports, Missions owning a
  worktree and announcing, cross-machine reports. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937/`.
* 2026-12-22: SHP-8 test rail built in nexus-p2p-ide: `core/src/test_rail.rs` reads results from the output of the local
  runners while a run is going and Run and test lists them in a side panel; the exit status stays the verdict. The
  gateway sandbox gives its output only at the end. Open: the engine's `nexus rail` command. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_091627Z_ide-app_8badb87/`.
* 2026-12-22: SHP-N4 signed relay directory built in nexus-p2p-network: one `relays.json` (Ed25519, own signature domain,
  SPKI pins, rising version with the highest one remembered, expiry), `p2preach relays keygen|pin|sign|show`, `serve` on
  every relay of the list with independent reconnect, `dial` through the target's relays, dial allow-list and revocation on
  all of them. Also a device key for the Go node's own dialer and p2pegress (open under SHP-N2), and the first run of
  `serve --dial-allow-fleet` with the real binaries. Runs `2026-12-22_085331Z_reach_ba5f99f` (58 of 59 packages; the failure
  was an older race in the gateway, fixed), `2026-12-22_091734Z_reach_dea5875` (59 of 59 on newest main), `2026-12-22_091010Z_gateway_548337d`, `2026-12-22_091515Z_reach_548337d`.
* 2026-12-22: SHP-5 repository memory built in nexus-p2p-ide (`core/src/repo_memory.rs`, Agent workspace > Repository
  memory): Markdown notes per repository in the app's data folder, shared by all worktrees; a read without a repository is
  refused; `MEMORY.md` and per-message recall go to the Agent chat as labelled data within two separate budgets (off until
  the person turns it on); the assistant can only propose a note. The index is rebuilt in memory from the files (the core
  has no SQLite crate). Open: the engine half, plain chat, Missions, sync between machines. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_095936Z_ide-app_d59a3d8/`.
* 2026-12-22: SHP-9 rewind and fork built in nexus-p2p-ide (`core/src/rewind_fork.rs`, `app/src-tauri/src/rewind.rs`,
  `RewindFork.tsx` in Agent chat). An Agent turn's start checkpoint is linked to its prompt; a rewind restores files only
  through `Checkpoints::restore` after the typed words, else it cuts the conversation only and says why files are not
  offered. A fork makes an agent worktree and a chat with a reviewed text excerpt. Open: the engine half, forking from the
  files as they were at an answer, reloading editor tabs after a restore. Evidence: nexus-p2p-ide `HistoryTest/runs/2026-12-22_100426Z_ide-app_c3bb91d/`.
* 2026-12-22: SHP-N15 port forwarding built in nexus-p2p-network (Go agent): `p2preach serve --port-forward-ports` exposes
  listed loopback ports to listed device keys, `p2preach forward` opens a loopback listener on the device, and
  `p2preach forwards list|close` shows each forward with the key id that opened it and closes it. It is one more entry in
  the existing forward map, so it runs over the relay, allow-list relay, relay list and punch paths unchanged, with TLS
  1.3 between the two agents inside. Caps on forwards, connections and idle time; audit lines in fixed words. Open: a
  UI, the gateway's in-process agent, the Python node, p2pegress, per-device caps, UDP, Windows. Run
  `2026-12-22_100151Z_reach_11c69fb` (60 of 60 Go packages, 14 of 14 real-binary checks) and
  `2026-12-22_101544Z_reach_164e880` (the same on newest main).
* 2026-12-22: SHP-N6 read-only slice built in nexus-p2p-network (Go gateway): `POST /v1/fleet/dispatch` ranks the
  caller's fleet machines for a job from data the gateway already holds and starts nothing. Only a signed ask from a
  live member of the API key's own fleet is answered; other fleets' machines never appear. The answer lists what the
  gateway does not know (network path quality, free GPU memory now). Open items are in the row. No new PC check: the
  route has no Windows-specific code. Run `2026-12-22_110013Z_gateway_8f152d6` (60 of 60 Go packages, SAST
  gate 0 new).
* 2026-12-22: third PC pass (nexus-p2p-ide 8e9cdf3, nexus-p2p-network 7a1f6fa22). SHP-PC-1 to SHP-PC-5 and the by-hand
  part of SHP-PC-N15 passed. Five finds, all fixed the same day: the whole window could be scrolled in Agent workspace
  (a new check that walks all 13 views found the same in Extensions and, in a low window, Routing pages), the scroll
  bar track was white, unsent message text rode into a fork's chat, and two tests failed on Windows only (a `\\?\`
  path handed to `git worktree add`; port numbers inside a block Windows reserves). New PC check SHP-PC-6. Runs
  `2026-12-22_133044Z_ide-app_8f42aef` (IDE: core 572 passed, 0 failed, 6 ignored; ui-smoke 272 passed, 0 failed) and
  `2026-12-22_133515Z_reach_c0d1d8a` (network: 60 of 60 Go packages with tests, SAST gate 0 new).
* 2026-12-22: SHP-N1 node keeper built in nexus-p2p-network: every Go node keeps its own verified copy of the fleet log
  (`internal/fleet/keeper.go`: add-only file under an OS lock, removals first, fixed refusal words, one fleet per file),
  syncs it with a carrier (`node.FleetSync`, gateway `GET /v1/fleet/log?removes=1`), reads it (`--fleet-op devices`),
  keeps it unattended (`--fleet-op keep`) and exchanges it with another machine with no gateway (`--fleet-op serve`
  behind a reach port forward). Row stays `[~]`: desktop and phone signers, Python node, automatic LAN gossip, the
  keeper inside the node's main loop, Windows (SHP-PC-N1). Runs `2026-12-22_120832Z_fleet_995160a` (full replay; fail on a port clash in an untouched reach
  test) and `2026-12-22_122608Z_fleet_995160a` (node module again, 37 of 37 packages); after the rebase
  `2026-12-22_123639Z_fleet_60d51cc` (fail on an untouched lab test) and `2026-12-22_125058Z_fleet_60d51cc` (37 of 37).
* 2026-12-22: SHP-N3 built in nexus-p2p-network (Go): the post-quantum key exchange of every session between two machines
  is set in one place, named wherever a person looks, and required with `--require-post-quantum on`. The agents of a
  relayed path read the two TLS hellos as they pass, so they can name and refuse a session that is not their own. A
  recorder at the relay's place proves that a known text never appears there, and a relay that rewrites the hello gets no
  session. Measured: the Python node has the hybrid with OpenSSL 3.5 and not with 3.0. Open items are in the row. Runs:
  `HistoryTest/runs/2026-12-22_153801Z_reach_4b682df` (pass), `HistoryTest/runs/2026-12-22_151440Z_reach_ad10588` (fail, first replay).
* 2026-12-22: SHP-N7 built in nexus-p2p-network (Go): `p2pnode --teleport-op` moves a git checkout with its unpushed commits and
  uncommitted changes to another machine of the same fleet, over a port forward or as a signed file. The network part of
  SHP-18. Tested with the real programs through a relay whose operator writes down every byte (nothing of the workspace
  appears), with a relay that changes or cuts bytes, a removed machine, forged lists, bundles with extra refs, names that
  lead out of the folder, huge sizes and packs that are used twice. Found on the way: `--fleet-yes no` (SHP-N1) signed
  without asking, and a race between starting and stopping the gateway; both fixed. Open items are in the row. Runs:
  `HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461` (pass), `HistoryTest/runs/2026-12-22_172022Z_teleport_6f0a523` (fail, first replay).
* 2026-12-22: SHP-N7 follow-up in nexus-p2p-network: teleport was tried with git 2.34.1 and 2.55.0 besides 2.43.0, and every
  test and file operation of it was read once more for Windows. Fixed: the newer git says in other words that an object is too
  large, so the refusal had the wrong word; on Windows a file that another program had open at the end of a run kept the private
  folder until the next run, and the person's list of ignored files was not looked for in `HOME`. The tests no longer depend on
  the settings of Git for Windows, on the right to make links or on the version of git. They have not run on Windows yet.
* 2026-12-26: SHP-N12 and SHP-N11 built in nexus-p2p-network (Go): one exchange between two machines of a fleet, on teleport's
  session, for the layout of a machine and for an index of agent sessions and token use that the node feeds itself. Tested with
  a member that lies about its id, replays, oversized and broken input, a machine removed in the middle of a session, three
  processes on one file, and the real programs through a relay. Open items are in the rows. New PC check SHP-PC-N11. Run:
  `HistoryTest/runs/2026-12-26_161429Z_fleet-views_3c4e4c2` (pass).
* 2026-12-26: SHP-N14 and the client of SHP-N6 built in nexus-p2p-network (Go). `p2pnode --ci-op` has a commit checked on another
  machine of the fleet and brings back a result that machine signed; `p2pnode --fleet-op dispatch` prints the gateway's ranking.
  Tested with strangers, removed devices, commands hidden in names, old and changed results, every limit, processes that try to
  survive, two askers at once, and the real programs through a relay with a runner that is killed. Found on the way: the log
  fields of a result were empty (a deferred change of an unnamed return value), a relative `--fleet-log` broke the native
  sandbox, and rights were given back through links; all fixed. Open items are in the rows. Run `2026-12-26_163844Z_fleet-ci_e2d27f8`.
* 2026-12-26: SHP-N13 and SHP-N10 built in nexus-p2p-network (Go), and the way between two machines opens by itself over a signed
  relay list. Sharing: the settings-share relay carries sealed parts, the person reads a draft first. Host access: each ability by
  itself, a list of who is in, `end` at once. The tests cover false relays and servers, strangers, devices removed in the middle of a
  session, traps in folders, two writers, shells that must not survive, and the real programs through a relay. Open items are in the rows. New PC
  checks SHP-PC-N10 and SHP-PC-N13. Runs: `HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0` (whole workflow; two tests and the
  scanner step failed) and `HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2` (the failed steps after the repairs: pass).

## 7. PC checks

* SHP-PC-1: IDE checkpoints on a Windows checkout (paths with spaces, CRLF files, long paths). First PC run
  2026-12-22 (nexus-p2p-ide 43af463): partial, a restore turned LF into CRLF under `core.autocrlf=true` and a
  366-character path was left out. Fixed the same day (settings pinned per call). PC recheck at 0ee6c16: both
  fixed; it found that `git add -u -- .` fails on an empty commit with git 2.56 (fixed, pathspec dropped) and that a
  `\\?\` data folder breaks the private index (fixed, prefix dropped). Second recheck at 8e9cdf3: pass.
* SHP-PC-2: lock files shared by two IDE windows on Windows (file replace semantics). First PC run 2026-12-22:
  fail, two processes wrote the same temporary file and damaged the table. Fixed the same day (unique temporary
  names, OS file lock around load-change-save, damaged table set aside). PC recheck at 0ee6c16: fixed (two and
  four processes, no lost claim); one lock wait timed out once under a heavy build, the wait is now 15 s. Second
  recheck at 8e9cdf3: pass.
* SHP-PC-3: make, open and finish an agent worktree on Windows (long paths, a file open in another program, CRLF).
  First PC run 2026-12-22 (0ee6c16): fail. Long paths were refused, and finishing while a file was open left a
  half-deleted folder the app would not touch. Fixed the same day (`core.longpaths=true` pinned, the folder is moved
  aside and back before git removes anything, a half-removed folder can be finished). PC recheck at 8e9cdf3: pass
  with `core.autocrlf` off and on and with a 332-character path.
* SHP-PC-4: repository memory on Windows (nexus-p2p-ide, SHP-5). Open a repository and one agent worktree of it in two
  IDE windows; both must show the same notes. Save the same note from both windows at once (one must be refused with
  "the note changed in another window", the file must never be damaged); try the names `CON.md`, `a:b.md` and
  `Build.md` (all refused); place a shortcut or symbolic link named `x.md` in the `notes` folder (not listed). PC run
  2026-12-22 at 8e9cdf3: pass (the second save was refused and the file held the first edit, the three names were
  refused, the link and the shortcut were not listed). Not covered: two saves in the same instant (they were about a
  second apart) and a hard link (it could not be made across drives). The core test
  `every_worktree_of_a_repository_shares_one_note_store` failed there because the test handed git a `\\?\` path;
  the test is fixed, recheck of the test pending.
* SHP-PC-5: rewind and fork on Windows (nexus-p2p-ide): rewind a chat with files in a checkout with CRLF files and a
  path with spaces, with a second IDE window open on the same folder (the chat's `.json.lock` file); fork from an answer
  and open the fork (worktree under the app's data folder, long path). PC run 2026-12-22 at 8e9cdf3: pass (both files
  came back byte for byte with CRLF and LF kept, "Put them back" restored the messages, the fork was made on its own
  branch and nothing was sent). The files were changed by a script between the turns, not by the model. Find: text
  typed but not sent rode into the fork's chat. Fixed the same day: the box is emptied on a folder change and the
  text is kept aside until asked for (see SHP-PC-6).
* SHP-PC-6: the IDE window on Windows (WebView2), found at 8e9cdf3 while checking the Outside agents panel (which
  passed: no sideways overflow down to 606 pixels wide). Finds: in Agent workspace the whole window had a second
  scroll bar, and scrolling it left empty space below the status bar; the side panel's scroll bar track was bright
  white. Fixed the same day (a scrolling panel now holds what is positioned inside it, the window itself cannot
  scroll, the page declares the dark colour scheme). Recheck pending: no window scroll bar in any of the 13 views at
  a low and a normal window height, dark scroll bar tracks, and, after "Fork" with text typed in the message box,
  an empty box in the fork with the bar "Text you had not sent ... is kept".
* SHP-PC-N1: the fleet log keeper on Windows (nexus-p2p-network, `p2pnode --fleet-op`). Not run yet. Check:
  `go test ./internal/fleet ./internal/node ./cmd/p2pnode -run "Keeper|Fleet"` (the POSIX mode and link test skips
  itself there); then by hand two `p2pnode --fleet-op sync` at the same moment on one `--fleet-log` (no op lost, no
  `.fleet-log-*` file left, `FILE.lock` stays), `keep` stopped with Ctrl+C, and `serve` on `127.0.0.1`. Unknown there:
  `LockFileEx` behaviour on a network drive, replacing the log file while `p2preach` reads it, and who can read the
  file (no POSIX modes: it takes the folder's ACL).
* SHP-PC-N3: post-quantum key exchange on Windows (nexus-p2p-network). Not run on a PC yet. The Go tests ran on GitHub's
  Windows machine and none of this row failed there (`HistoryTest/runs/2026-12-22_170841Z_ci-reach-windows_fef9381`; its log
  names failed tests only, so run them on the PC all the same). Check: `go test ./internal/reach
  ./internal/node ./internal/egress ./cmd/p2preach ./cmd/p2pegress`; then by hand a node (native or in Docker) that joins
  a gateway through a relay: `GET http://127.0.0.1:8081/status` must show `"gateway_key_exchange": "post-quantum hybrid"`
  and the gateway side's log `key_exchange="post-quantum hybrid"`; the same after a direct path came up
  (`path=quic`); `p2preach dial --require-post-quantum on` with a program that has only X25519 (for example `curl` with
  an OpenSSL older than 3.5, or `curl --curves X25519`): it must say "insufficient security level" or an SSL alert, and the
  dial log the reason. Unknown there: whether the 2 s wait at the end of a refusal is enough on Windows, where closing a
  socket with unread bytes resets the connection, so the alert could get lost (the session is refused either way).
* SHP-PC-N7: teleport on Windows (nexus-p2p-network, `p2pnode --teleport-op`). Not run yet. Check: `go test ./internal/teleport
  ./internal/fleet ./cmd/p2pnode` and `go test ./internal/reach -run Device` (git must be installed; tests with shell scripts and
  named pipes skip themselves there, tests with links where the account may not make any); then by hand, between Windows and a Linux machine or VM, in
  both directions: `pack`, `unpack`, `confirm` with a file, and `accept` and `send` through `p2preach serve` and `forward`; a
  checkout with CRLF files under `core.autocrlf=true` ("files differ by Windows line ends only" is expected, no change), paths
  over 260 characters, spaces and umlauts, a file marked executable in git; Ctrl+C in the middle of a large `unpack` (no
  `git.exe` and no `.teleport-*` folder stays); `status` and `confirm` again and again in one window while `accept` takes
  workspaces in another (none of them may say that the log cannot be used or written). Unknown there: whether a sync can save
  `fleet.json` (SHP-N1) in the moment another program reads it (Windows replaces no open file, and that save is not tried
  again); whether Defender or an indexer holds a new file long enough to block the last rename (it is tried again for a few
  seconds, then the answer is `failed` and nothing is left); `taskkill` on git's children; who can read the private folder
  and the log (no POSIX modes: they take the folder's ACL); and Windows Firewall asking about the loopback listener.
* SHP-PC-N10: host access and the way over the relays on Windows (nexus-p2p-network, `p2pnode --host-op`, `--relays-file`). Not run yet. Check:
  `go test ./internal/hostapi ./internal/fleetway ./cmd/p2pnode -run "Host|Way|File|Access|Trap|Chat|Session"`; then by hand: `serve` on Windows
  with a folder on another drive, `get` and `put` from Linux (names with umlauts, a file that is open in another program), `end`, and
  `terminal` from PowerShell and Windows Terminal to a Linux machine (arrows, Ctrl-C, Ctrl-], a new window size, the window afterwards);
  two services at once, the first ended in Task Manager. Unknown there: who can read the access file (no POSIX modes).
* SHP-PC-N8: borrowing a box from Windows (nexus-p2p-network, `p2pnode --box-op`). Not run yet; lending is Linux only. Check:
  from Windows `claim --box-to` a Linux machine with a relay list, `run` with `--box-stdin` of a file saved by Notepad, `list`,
  `release`, Ctrl+C during a `run` (the command on the lender ends), and that `--box-dir` is readable by this user only (no
  POSIX modes there). `go test ./cmd/p2pnode -run Box` (the relay test skips itself there).
* SHP-PC-N11: fleet views on Windows (nexus-p2p-network, `p2pnode --view-op`). Not run yet. Check: `go test ./internal/fleetview
  ./cmd/p2pnode -run "View|Layout|Usage|Process|Merge|Server|Member|Sync"` and `go test ./internal/node -run FleetUsage`; then by
  hand: `layout-watch` in one window while `layout-set` runs again and again in two others (no change lost, no `.fleet-view-*` file
  left, no "in use"); a node with `fleet_usage_file` stopped with Ctrl+C (the last job is in `usage-show`); titles with umlauts typed
  in PowerShell and cmd; `serve` and `usage-sync` with a Linux machine through `p2preach`. Unknown there: how long Defender keeps the
  file open after a rename (it is tried again for five seconds), and who can read the files (no POSIX modes: they take the
  folder's ACL).
* SHP-PC-N13: sharing a conversation on Windows (nexus-p2p-network, `p2pnode --share-op`). Not run yet. Check: `go test
  ./internal/convo ./internal/convshare ./internal/ownfile ./cmd/p2pnode -run "Share|Parse|Clean|Copy|Guest|Live|Draft|Link|Carrier|Answers"`; then
  by hand: `prepare` from a coding agent's file under `%USERPROFILE%`, the draft saved by Notepad (BOM, CRLF), `start` with a live share
  while the agent writes, `view` with a pasted link in PowerShell, cmd and Windows Terminal, umlauts and emoji in the text.
* SHP-PC-N14: a fleet CI runner on Windows (nexus-p2p-network, `p2pnode --ci-op`). Not run yet. Check: `go test ./internal/fleetci
  ./internal/sandbox ./cmd/p2pnode` (tests with sh scripts skip themselves there); then by hand, with a checks file that has
  `"sandbox": "none"`, `path` with the folders of Go and git and one check such as `go vet`: `offer` on Windows and `run` from a
  Linux machine through `p2preach`, and the reverse; a check that starts `ping -n 100 127.0.0.1` in the background, one that runs
  over `timeout_s`, and `cancel` (no process of the job may stay in Task Manager, and `run` in the job's folder must be gone); the
  same after `offer` was ended in Task Manager; `max_procs` 5 and `memory_mb` 64; a program that keeps a file open while the
  folder is removed. Unknown there: whether the job object works when `offer` itself runs in one (a service, a terminal),
  whether Defender keeps files open, and `.cmd` programs as a step.
* SHP-PC-N15: port forwarding on Windows (nexus-p2p-network, `p2preach`). PC run 2026-12-22 (nexus-p2p-network
  7a1f6fa22): the by-hand part passed on loopback. `go test ./internal/reach` had one failure in an older test of the
  package, `TestPunchTCPMappedCandidate`: Windows keeps TCP ports 49697 to 49996 reserved there and all 8 tries of the
  test fell into that block. After a refused number the test helper now asks for one that is free on TCP and on UDP
  below the dynamic range, and a new test runs that branch on every system (recheck of the test pending). Check: `go
  test ./internal/reach ./cmd/p2preach` (the admin-socket tests skip themselves there); then by hand `serve
  --port-forward-ports` with `--port-forward-admin` in the user profile, `forward`, a fetch through it, `forwards
  list` and `forwards close`; that `--listen 0.0.0.0:PORT` is refused; and that Windows Firewall does not ask to open
  the loopback listeners. Unknown there: Unix-socket support and who can open the socket file (no POSIX modes), and
  SIGHUP for the key list (Windows has none, so a key removal needs a restart).
* 2027-01-02: SHP-N9 first slice built in nexus-p2p-network (Go): dual-confirmed phone pairing and held approvals from a browser; push notifications left out.
