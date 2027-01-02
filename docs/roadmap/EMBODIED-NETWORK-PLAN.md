# Embodied-capable P2P-AI network (EMB-40..47, ENW-1..16)

**What this is.** The plan for bringing NEXUS's embodied faculties (screen atlas, skills, competence, voice, action
receipts; nexus-engine `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md`, crate `nexus-embodb`) to the open,
decentralised P2P-AI network, and for the private master repository (the master/federation) to use them. Started 2026-12-09 at the
maintainer's request: *"a fully robust and hard-coded embodied capable and decentralized and open source
capabilities, further support and facilitating truly never seen before agentic capabilities publicly and open
sourced with decentralized design and framework in mind."*

- **One-machine side** (atlas, skills, vault, saga journal, ...) stays in nexus-engine (rows EMB-1..34, thread
  "Design embodied-AI database architectures"). Shared formats: the signed pack `nexus-embodb-pack-v1` (EMB-14) and
  action receipts (EMB-23). Any change to those formats is agreed with that thread first.
- **Network side** (this page): rows EMB-40..47 from section 9.3 of the nexus plan, plus new rows ENW-1..16.
- **Private side**: the receipt transparency log (EMB-46) and the network-wide consent/revocation list (EMB-47) run on
  the private master. Their master code stays in the private master repository; this public repo holds only the formats and
  the verifiers every node needs.

## 1. Working rules

| Id | Rule |
|---|---|
| ENW-R1 | Every switch is **off by default** and in its own file (`embodied_*.go`, `internal/embodied*`), so one line removes it (maintainer rule 2026-12-05). |
| ENW-R2 | **Deny by default for remote hands.** A node acts for someone else only for a capability its owner switched on, inside a scope signed for that one task, in a sandbox, until a short lease ends. Irreversible steps (send, pay, delete without trash, post publicly) are never allowed remotely: the scope grammar has no way to say them. |
| ENW-R3 | **Counts and hashes travel, people's data does not.** Packs carry structure, not screen text; replay reports carry counts; receipts are published as hashes; warnings need k distinct reporters (k-anonymity). |
| ENW-R4 | **Signed evidence is a claim, not proof.** Signatures prove who said it; scores, counts and packs stay untrusted data for every consumer (never copied into a prompt; nexus imports still check every step against the live screen). |
| ENW-R5 | **Never re-shared.** A node passes on only what it learned itself (same rule as experience sharing and `nexus-embodb` peer tables). |
| ENW-R6 | **Bounded everywhere** (CWE-400, CWE-770): sizes, counts, rates per key and per gateway, all checked before parsing further. |
| ENW-R7 | Cross-language formats ship a vector test: the Go reader is checked against bytes the Rust writer made. |

## 2. Rows

Status words: `done` (code + test + archived run), `partial`, `open`, `pc` (needs the single PC pass), `design`.

### 2.1 Rows from the nexus plan (section 9.3)

| Id | What | Where | Status |
|---|---|---|---|
| EMB-40 | **Skill and atlas commons**: gateways hold signed `nexus-embodb-pack-v1` packs per app (and app version label); anyone with a key can publish a pack signed by its publisher key and fetch packs; consumers still import only from keys they trust. Gateway checks signature, Merkle root, segment digests and caps before storing. | gateway `embodied_commons.go`, `GATEWAY_EMBODIED_COMMONS=on` | done (local commons, 2026-12-12); federation relay = ENW-1 |
| EMB-41 | **Reputation by replay**: nodes report how many times a pack's skills replayed and failed; one vote per reporter key per pack (latest replaces), publisher keys cannot vote on their own packs, score = Wilson lower bound of success votes. | `embodied_commons.go` | done (2026-12-12) |
| EMB-42 | **App-update early warning**: replay reports name the app version; when at least k distinct reporters (default 5) see a pack fail on a version where it worked before, the commons lists a warning so nodes switch to fallbacks before failing. | `embodied_commons.go` `GET /v1/embodied/warnings` | done (2026-12-12) |
| EMB-43 | **Remote hands**: nodes advertise embodied capabilities (OS + apps, phone, robot arm, printer) and run scoped tasks for others in a sandbox, returning signed action receipts. | scope grammar `P2P-AI-Nodes/Go/embodiedscope`; gateway relay `embodied_hands.go` (`GATEWAY_EMBODIED_HANDS=on`); provider helper `P2P-AI-Nodes/Go/embodiedhands` (re-verifies, admits by owner policy, gates every step); the real desktop executor is NEXUS's UI Automation executor (nexus EMB-PC-1), checked in ENW-PC-3 | done 2026-12-12 (network side) |
| EMB-44 | **Rehearsal service**: a node with spare capacity runs EMB-21 dry runs in throwaway VMs/overlays for weaker nodes; inputs carry vault handles only. | network side = remote hands with capability `rehearsal.vm` and sandbox `vm` (`embodied_hands.go` relay, `embodiedhands` gate, scopes carry vault handles only); the dry-run executor is nexus EMB-21 on the providing node (PC check ENW-PC-3 covers the same path) | done 2026-12-12 (network side) |
| EMB-45 | **Errand recipe commons**: step lists for common errands (renew, file a claim) with required documents and checkpoints, published only above k distinct contributors, no values. | nexus pack v2 segment `recipes` (pack_v2.rs, value guard); Go `embodiedpack.CheckContent` at publish; listed only at k distinct publishers in `GET /v1/embodied/consensus?kind=recipes` (`embodied_consensus.go`) | done 2026-12-12 |
| EMB-46 | **Receipt transparency log**: an append-only RFC 6962 Merkle log of hashed action receipts on the Private master, signed tree heads, inclusion and consistency proofs, so a person can prove what their agent did and did not do. | Private `master/registry/src/receipt_log.ts` (`MASTER_RECEIPT_LOG=on`); public verifier `P2P-AI-Nodes/Go/receiptlog` | done (2026-12-12) |
| EMB-47 | **Consent and identity across the network**: voice consents, vault policies and remote-hands scopes signed with the P2P-AI identity, revocable everywhere through a signed revocation list from the master. | scope ids + revocation check in `P2P-AI-Nodes/Go/embodiedscope`; master-signed list `GET /v1/embodied/revocations` in Private `master/registry/src/embodied_revocations.ts` (`MASTER_EMBODIED_REVOCATIONS=on`), vector shared with the Go reader | done 2026-12-12 |

### 2.2 New rows (this page, 2026-12-09)

What people ask an AI to do is mostly *errands across apps and devices*. One machine can learn them (nexus plan
section 9.1). A network can do things one machine never could: learn an app once for everyone, notice an app update
breaking things before you hit it, lend a body you don't have, and prove afterwards what was done.

| Id | Idea | Why it was not possible before | Status |
|---|---|---|---|
| ENW-1 | **Commons federation**: members send pack heads (not bodies) to the hub, which relays them to other members; bodies are fetched on demand from the publishing gateway. Same three opt-ins as experience sharing. | `embodied_federation.go`: `GATEWAY_EMBODIED_FEDERATION` (share, accept or both) + `GATEWAY_EMBODIED_FEDERATION_HUB=on`, heads verified at hub and receiver, `GET /v1/embodied/federated` with fetch links, never re-shared | done 2026-12-12 |
| ENW-2 | **Body directory**: a node advertises a coarse body schema (EMB-29): OS family, apps + version labels, devices (camera, printer, arm, phone), sandbox kind; menus only, no device names. "Who can open a `.dwg` in AutoCAD 2026 in a VM?" becomes a query. | `GET /v1/embodied/bodies?capability=&app=&os=` in `embodied_hands.go`: menus, app ids and device kinds only, no owners | done 2026-12-12 |
| ENW-3 | **Consensus skills**: when k publishers' skills for the same app version agree step by step, the commons offers the agreed steps as one skill with a combined score; disagreeing steps are marked. | `embodied_consensus.go`: `GET /v1/embodied/consensus?kind=skills`, k distinct publishers per app, fingerprint and name, step-by-step agreement, disputed steps marked, mean score of agreeing packs | done 2026-12-12 |
| ENW-4 | **Split-knowledge errands**: a remote node gets one step and vault *handles*, never the whole errand or the values; the person's own node resolves handles at the last moment. No helper ever sees the full picture. | agents shipped the whole context to whoever did the work | done 2026-12-12 (network side): a scope names one task's intents, a step budget and `vault:` handles only (values cannot be expressed, `embodiedscope` handle grammar); the provider gate refuses any handle not in the scope; splitting an errand into per-node scopes is the requester's planner (nexus) |
| ENW-5 | **Witnessed done**: a second, independent node checks a remote-hands result against the task's done-criterion (EMB-32), e.g. a file hash or a page state, and co-signs the receipt. | gateway `embodied_trust.go` witness asks and signed verdicts; node `embodiedwitness` statement and `embodiedhands` `Witness`/`WitnessOnce` with an SSRF-guarded https checker; criteria `url_sha256` and `page_contains` | done 2026-12-12 |
| ENW-6 | **Lease and dead-man stop**: remote hands run under a lease (default 120 s, renewed by heartbeat); a lapsed lease stops the executor at the next step boundary. Physical nodes (arms, IoT) also carry owner-signed envelopes (speed, force, zones). | lease in the scope; requester heartbeats `POST /v1/embodied/hands/tasks/{id}/heartbeat`; the provider gate renews only from a newer heartbeat and stops at the next step when the lease lapses, on cancel, expiry or revocation (`embodiedhands`, e2e tests) | done 2026-12-12 |
| ENW-7 | **Accessibility gap reports**: from atlas structure only, count unlabeled or unreachable controls per app version and publish the counts (k-anon) so app makers and screen-reader users see where apps fail. | `embodied_gaps.go` kind `a11y`: nodes report counts from their own atlas (controls, unlabeled, unreachable); rows listed only at k distinct reporters, medians; node-side counting is nexus atlas work | done 2026-12-12 (gateway) |
| ENW-8 | **Exploration bounty board**: nodes publish "can't do yet" gaps (app + version + intent, counts only); nodes with sandboxes map those apps (EMB-31 curiosity) and publish packs. | `embodied_gaps.go` kind `cannot_do` (app, version, intent from the scope menu): k-anonymous board `GET /v1/embodied/gaps`, one entry per key per row, 200 reports per key per day | done 2026-12-12 (gateway) |
| ENW-9 | **One owner, one body**: the same person's nodes (PC, laptop, phone, home server) form a private body: triggers on one fire actions on another ("when the build finishes on the PC, tell me on the phone"). Owner-scoped, never public. | node `embodiedbody` (owner-signed cert, node-signed signals, pull proofs) + `embodiedhands` `Body`/`SendSignal`/`PullSignals`; gateway `embodied_body.go` relay, queues per node and owner, owner rules stay local | done 2026-12-12 |
| ENW-10 | **Small models, big hands**: a 1-3 B local model with commons skills vs. the same model exploring alone; measure success rate and seconds per task. Decides how much the commons is worth. | measured 2026-12-12 ([enw10-small-model-study.md](../research/enw10-small-model-study.md)): 3B alone 58 %, skills pasted in the prompt 46 %, replay plus model only on drift 88 % at 1.8 s/task; decision: executors replay skills with a per-step screen check and call the model only for missing controls | done 2026-12-12 |
| ENW-11 | **Pack provenance**: pack heads name an app version fingerprint (hash of the app's main binary or package id) so "Excel 16.89" means the same thing everywhere. Format change, agreed with the nexus thread first. | pack v2 head `app_fps` (sha256-main-binary or package-id per app); Go reader checks them; commons lists them and filters with `?fp=` | done 2026-12-12 |
| ENW-12 | **Irreversible never remote**: a network-wide denylist of intent classes (pay, send, publish, delete-without-trash, change credentials) that no scope can grant and no commons skill may contain as an automatic step. | enforced by prompt text, not by grammar | done 2026-12-12 (scope grammar has no such class; commons refuses skills whose steps target send/pay/delete/credential labels, `embodiedpack.IrreversibleSkills`, error `irreversible_step`; English labels only, executors still classify every step; since 2026-12-22 the whole visible name is read, by the same rule as nexus-database, and stored packs are checked again at start) |
| ENW-13 | **Receipt-backed reputation**: a node's remote-hands score counts only tasks whose receipts are in the transparency log (EMB-46) and that the requester did not dispute. | gateway `embodied_trust.go`: log inclusion proofs against `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS`, requester disputes, `GET /v1/embodied/reputation/{node}`; score counts logged, undisputed, unrejected tasks only | done 2026-12-12 |
| ENW-14 | **Vocal and sound commons**: non-speech vocal gestures (EMB-28) and labelled sound events (EMB-8) shared as packs; any voice-derived item needs a signed consent (EMB-47). | pack v2 segments `sounds` and `vocal`; voice-derived items need the speaker's signed `share` consent, checked at publish and again at download (expired consent = segment not served) | done 2026-12-12 |
| ENW-15 | **Physical rehearsal**: robot/IoT nodes rehearse in a simulator twin before the real device moves; the receipt names the simulator run. | gateway refuses a `robot.move` done without a passing rehearsal record; node `embodiedhands.Rehearser` runs the simulator twin first and refuses without one; the simulator itself is the owner's (nexus EMB-27 atlas over devices) | done 2026-12-12 (network side) |
| ENW-16 | **Private master view**: the private master's studio shows commons health (packs, scores, warnings) and the transparency log's tree head, read-only. | Private `master/web/src/pages/Embodied.tsx` (`VITE_MASTER_EMBODIED=on`, admin tab), also shows federated heads and bodies; run `2026-12-12_184055Z_web-embodied_edae2aa` 322/322 | done 2026-12-12 |

## 3. How it fits together

```mermaid
flowchart LR
  subgraph Node A [NEXUS node A]
    A1[nexus-embodb atlas + skills] -->|pack-export, Ed25519| A2[pack]
    A3[executor] -->|action receipt| A4[receipt hash]
  end
  subgraph GW [P2P-AI gateway]
    C[embodied commons\nverify + store + votes]
    W[warnings k>=5]
  end
  subgraph Master [private master]
    L[receipt transparency log\nRFC 6962 + signed tree head]
    R[revocation list]
  end
  A2 -->|POST /v1/embodied/packs| C
  B[node B] -->|GET packs, import only trusted keys| C
  B -->|POST replays counts| C
  C --> W
  A4 -->|POST /v1/receipts| L
  B -->|verify inclusion proof\ninternal/receiptlog| L
  R -->|signed list| B
```

## 4. Security model (summary; feature pages carry the detail)

- **Spoofing / tampering** (STRIDE S, T): Ed25519 over the pack head and over tree heads; SHA-256 segment digests and
  RFC 6962 Merkle roots (CWE-345, CWE-347, NIST SI-7). Gateways re-verify; consumers verify again with their own keys.
- **Repudiation** (R): action receipts in an append-only log with consistency proofs; a log that rewrites history is
  caught by any client holding an older tree head (NIST AU-9, AU-10).
- **Information disclosure** (I): structure only, labels only on the publisher's opt-in, counts with k-anonymity,
  receipts as hashes (CWE-200, CWE-359).
- **Denial of service** (D): size and rate caps before parsing (CWE-400, CWE-770).
- **Elevation of privilege** (E): remote hands deny by default, scope signed per task, no irreversible class in the
  grammar, lease expiry, owner opt-in per capability (NIST AC-3, AC-6, OWASP LLM06 excessive agency).
- **Sybil votes**: one vote per gateway key per pack, publisher cannot vote on own pack, Wilson lower bound makes a
  few votes worth little; key issuance is the cost (admin or key issuer), same as reputation.go.

## 5. PC-only checks (add to the single PC pass list)

| Id | Check | Status |
|---|---|---|
| ENW-PC-1 | Export a real Notepad pack on the PC (after EMB-PC-1), publish it to a local gateway with `GATEWAY_EMBODIED_COMMONS=on`, fetch it from a cloud node, import with `--trust`, replay, report the replay; check the score moves. 2026-12-20 on adb7893f3: flow passed (publish, verify, trust refusal, import, 5/5 replays, votes, own vote 403, restart) but the commons folder and state file inherited the drive ACL on Windows (CWE-732); fixed in the gateway (owner-only DACL), recheck PASSED 2026-12-20 on 6281009fe: an old loose folder was repaired at the first start; commons, packs, index.json, pk_*.json and state.json show only the user and SYSTEM. | done 2026-12-20 |
| ENW-PC-3 | Remote hands across two machines: gateway with `GATEWAY_EMBODIED_HANDS=on` reachable from both; on the PC `p2phands serve` (first `--executor dry`, then `--executor exec` with NEXUS's UI Automation executor speaking the line protocol, after EMB-PC-1) offering `desktop.app` for `notepad`; from a cloud box `p2phands request` to done; then `--stop-beats-after` and check the executor stops within one step after the lease. Steps in docs/commands/p2phands.md. 2026-12-12: dry part and dead-man stop passed on Windows (8/8 at 4c6370cd, PC pass zip 12e; logs held by the PC pass); exec part waits on nexus EMB-PC-1. 2026-12-20 on adb7893f3: exec part PASSED, UIA executor drove the real Notepad; after the lease lapsed the requester stopped with lease_lapsed and no Notepad action followed. | done 2026-12-20 |
| ENW-PC-2 | Run the Private master with `MASTER_RECEIPT_LOG=on` on the owner's Linux server behind the Cloudflare tunnel; append receipts from the PC and verify inclusion from a cloud box. | pc |
| ENW-PC-4 | People first on Windows (ENW-20): `p2phands serve --yield-idle-s 30 --executor dry` with a steps file of three steps and a slow requester; submit a task, move the mouse after the first step and check the task ends `stopped` / `owner_present` with one step, `GET /v1/embodied/bodies` shows `person_present: true`, a new submit gets 409, and after 30 s without input a new task runs to `done`. Repeat with `--presence-file`. 2026-12-22 on 792321b53 (Windows 11): PASSED, presence file and 30 s idle switch both ways, reputation counted only the 3 done tasks. Finding: the gateway flag was up to 24 s stale after the person arrived (25 s poll); the provider now polls every 5 s at most when a presence switch is on. Not covered on the PC: the mid-task stop (cloud test only). | done 2026-12-22 |
| ENW-PC-5 | Yield and resume on Windows (ENW-31): `p2phands serve --yield-idle-s 10 --yield-wait-s 120 --executor dry`; use the mouse during the task, then leave it alone: the task must pause, print the resume line and end `done`; keep using the mouse past 120 s on another task: `stopped` / `owner_present`. First run 2026-12-22 (Windows 11): PARTIAL. Pausing worked, but two faults showed: a task that did all its steps in 171 s ended `stopped` / `provider_gone`, and a pause longer than the 60 s lease ended `lease_lapsed` although heartbeats arrived. Both fixed 2026-12-22 in 0ab635818: the provider reads its running task between the steps, which is its sign of life and renews the lease ([embodied-hands](../features/embodied-hands.md), "Long tasks and long pauses"); cloud runs `2026-12-22_133139Z_embodied-long-tasks_0ab6358` and `2026-12-22_133536Z_embodied-long-smoke_0ab6358` pass. Recheck 2026-12-22 at 276a52e08: twelve steps with `--dry-step-s 10` ended `done` after 120 s under one provider id and counted once in the reputation; after a gateway restart the provider registered again 2.6 s later and finished a request; Ctrl-C and closing the console window removed the registration (exit code 0). Still to come, with a person at the mouse: a long pause, a silent requester, a cancel, and staying past the budget. Steps in the project file `pc-pass/embodied-network-pc-steps.md`. | pc |
| ENW-PC-6 | "I'm here" switch in NEXUS Desktop on Windows (ENW-33): the card creates and removes the presence file, "here" is instant, "away" asks first, the folder is owner-only, and a `p2phands serve --presence-file` provider obeys it. Steps in the project file `pc-pass/embodied-network-pc-steps.md`. | pc |
| ENW-PC-7 | Signals between own machines on Windows (ENW-26): `p2phands listen` on the PC with a real device list hears `p2phands signal` of a cloud box and the other way round, while `p2pnode --fleet-op keep` writes the same list file; a removed machine is neither heard nor hears; Ctrl-C and a closed console window end `listen`; the lines read well in PowerShell. PC run 2026-12-26: everything passed but the rights of the list file, which were repaired the same day ([2026-12-26_143732Z_embodied-signals-windows_ad3b94a](../../HistoryTest/runs/2026-12-26_143732Z_embodied-signals-windows_ad3b94a/RUN.md)); the recheck of that step passed at 940910bbb on 2026-12-27. Steps in the project file `pc-pass/embodied-network-pc-steps.md`. | done 2026-12-27 (PC) |

## 5a. Part 2 (2026-12-22): what the newer network features make possible

Owner ask 2026-12-22: look at everything added since this plan was written, say what each makes possible here and
whether it is worth building, add further ideas, and start building. "Worth it" follows the owner's triangle
(speed, accuracy, usage) plus safety; a row that needs another thread's files names that thread and is agreed
with it first. Rows that depend on a measurement say so and are measured before they are built.

| Id | Idea | Builds on | Worth it | Status |
|---|---|---|---|---|
| ENW-20 | **People first**: the person at a provider's machine always wins over remote hands. While they use it the provider tells the gateway (`person_present`, new tasks get 409), refuses queued tasks and stops a running task before its next step with `owner_present`; nothing is counted against the provider. `p2phands serve --yield-idle-s N` (Windows input idle time) and `--presence-file PATH` (any OS). | Sheprd "people before agents" leases (SHP plan); ENW-6 dead-man gate | Yes, safety. Small, no new dependency, off unless asked for. | done 2026-12-22 (ENW-PC-4 passed) |
| ENW-21 | **Packs in the community hub**: a commons pack is listed as hub kind `embodied-pack` so it gets the hub's search, summaries, verified publishers, federation and leases (popular packs stay available when the uploader is offline). The commons stays the place that checks pack content and replay votes; the hub only lists and carries. | Community sharing hub (CSH-15..17, 25) | Yes. Discovery and availability are the commons' weak points and the hub already carries any kind. Needs the hub thread's agreement on the kind and on one vote source. | done (library/contract + gateway join + unit tests; `embodied_hub_bridge.go` `GET /v1/embodied/hub` + `P2P-AI-Gateways/Go/internal/embodiedpack` `ValidateDescriptor` for `embodied-pack`/`nxdb-pack`; desktop and IDE community pages reading the score pending) |
| ENW-22 | **Scored executors**: a hands advert may carry the benchmark host card of the model its hybrid executor falls back to; a requester may ask for a minimum score, and the directory shows it. | Minimum-score routing (NBS-45/46); ENW-10 result (the model decides 21 points of success on missing-control steps) | Yes for accuracy, medium effort. Only matters for hybrid executors; pure replay is unaffected. | done 2026-12-22: gateway `embodied_executor.go`, node `embodiedhands/executor.go`, `p2phands node-id`, `serve --executor-score`, `request --min-score`; the provider's own number never counts without a matching measurement by an admitted key |
| ENW-23 | **Hands benchmark**: the ENW-10 simulated-app tasks as a signed benchmark pack, so executor models get a comparable "hands" score instead of a one-off study. | NBS packs and score formula (NBS-2/3) | Measure first: only worth it if the score separates models the way the ENW-10 study did (3B 88 % vs 1.5B 71 % hybrid). | deferred: measured 2026-12-22 (217 items, `docs/research/enw23-hands-benchmark-measurement.md`). Not built as designed: a name comparison with no model solves 88 % against 42 % (3B) and 32 % (1.5B), and the model order flips on two of three rename styles. Needs items a name comparison cannot solve |
| ENW-24 | **Paid remote hands**: a quote per step budget, paid from a prepaid session; the provider is paid only for a task that is `done` with a logged receipt, and a stop, refusal or `owner_present` is refunded. Irreversible steps stay refused, paid or not. | Paid jobs and sessions (NSR-31/33); ENW-13 logged receipts | Later. It gives providers a reason to offer bodies, but money raises the abuse stakes, so it waits for ENW-PC-2 (receipt log on the real server) and real demand. | deferred |
| ENW-25 | **A2A front door**: an outside A2A agent asks for hands as an A2A task; the owner's approval maps to A2A input-required. | A2A support (A2A-1..4) | Not now. A2A is kept off public-trust gateways and carries no coordination by decision (A2A D6/D7), and a scope must be signed by a requester key the outside agent does not hold. Revisit if those decisions change. | deferred |
| ENW-26 | **One fleet, one body**: the owner's signed device list becomes the source of body certificates, so a machine is enrolled once and both features agree on who owns it. | Sheprd fleet log (SHP-N1: library, gateway carrier and node keeper done); ENW-9 body | Yes. No second enrolment, no cert to copy, renew or revoke, and a lost machine is cut off by one removal. Built so that no machine needs remote hands to take part. Reading the relay for it showed two faults in ENW-9: a signal fetched later than a minute was thrown away, and strangers could block a machine for good; both fixed. | done 2026-12-22 (cloud): every machine signs a 15-minute cert itself, the receiver judges by its own copy of the list (`embodiedhands/signals.go`), gateway `POST /v1/embodied/body/pull`, `p2phands signal` and `listen` ([embodied-body.md](../features/embodied-body.md)). Windows check is ENW-PC-7. SHP-N1's phone and desktop signers are not needed for it |
| ENW-27 | **Same answers as NXDB**: the gateway's directory, consensus and reputation are tested against NXDB's shared vector, so `nxdb serve --embodied` and a gateway never disagree. | NXDB-58.W2/W3/W5/W13 (shared vector already copied into `embodiedpack/testdata`) | Yes, cheap, catches drift (two disagreements were already found and fixed by hand on 2026-12-22). | done 2026-12-22: advert, witness verdict and consensus were already tested against the shared vector (`embodied_nxdb_test.go`, built by the NXDB thread, d265f1ff). Reputation is now replayed against NXDB's 21-step vector (`embodied_nxdb_reputation_test.go`, vector from nexus-database ad12797). One real difference was found and fixed: the gateway took a receipt only when it was proven, NXDB at the report; the gateway now refuses a reused receipt at the report too. Four differences that remain by design are listed in `docs/features/embodied-trust.md` |
| ENW-28 | **Replays as training rows**: consented, witnessed, value-stripped successful runs become training rows for a small executor model. | Distillation and LoRA service (DST/LTS); ENW-5 witnesses; pack `NoValues` rule | Study only. ENW-10 says replay already beats the model wherever a skill exists, so the gain is limited to missing-control steps, and screens are private data. Build only if a measured gain shows up on that slice. | done (library/contract + unit tests; `P2P-AI-Gateways/Go/internal/embodiedpack` `SanitizeReplayToRow`/`CanonicalReplayDigest`/`RedactText` enforcing consent, independent Ed25519 witnesses, value-stripping, and RE2 redaction; live DST/LTS training-pipeline wiring and empirical gain measurement pending) |
| ENW-29 | **Gap board**: the commons says which published "cannot do yet" gaps a pack has answered, so sandboxes do not explore what is solved and testers know which pack still needs a report. | ENW-7/8 gaps; intent tag per skill (nexus-database b5f1cb8, inside the skill's digest) | Yes, simulated first ([enw29-gap-board-simulation.md](../research/enw29-gap-board-simulation.md)): visible intents raise the share of needs met from 81 to 89 % and cut exploration to a fifth; a board on overall pack votes closes 13 to 23 % of gaps with a bad skill, one on reports that name the intent none. | done 2026-12-22 (gateway): `embodiedpack/skills.go` checks the tags, `embodied_gap_board.go` adds `intents` to pack summaries, `?intent=`, replay reports with `app` and `intent`, and `GET /v1/embodied/gaps/board`. Nothing is paid, see ENW-35 |
| ENW-30 | **Unlabeled-control gaps**: gap reports count controls a pack could not label or reach per screen state. | NXDB-58.W7 (atlas counts, nexus-database 276da70); ENW-7 | Yes. Without a small change here nothing could be sent: the gateway demanded a count of controls the keyboard cannot reach, and no screen reader in our repositories measures it (searched 2026-12-22); Chrome's accessibility tree only ever says "focusable: true" (checked on Chromium 158). | done 2026-12-22: nexus-database prints the report bodies (`nxdb body gap reports`, 6d9598b); the gateway takes `a11y` reports without `unreachable` and shows the reachability median only with k reporters that measured it |
| ENW-31 | **Yield and resume**: when the person takes the machine back for a moment the task pauses and resumes from the same step instead of stopping. | ENW-20; nexus saga journal (EMB-18b) | Medium. Saves repeated work on long tasks; needs an executor checkpoint, and a resume must re-read the screen first. After ENW-PC-4. | done 2026-12-22 (cloud): `Provider.YieldWait` + gate answer `resync`, `p2phands serve --yield-wait-s`; the step is not admitted after a pause and every gate check runs again. Real-desktop check is ENW-PC-5 |
| ENW-32 | **Hands provider in the other node languages**. | Python, Rust, TypeScript and C++ nodes | No: those nodes are deprecated (ADR-034) and the Go helper plus the line protocol already serve any executor. | deferred |
| ENW-33 | **Desktop card**: NEXUS Desktop shows remote-hands state and an "I'm here" switch that writes the presence file. | ENW-20; desktop Embodied memory card (nexus EMB-13b) | Yes, small; belongs to the desktop owner thread. | done 2026-12-22 (cloud): built in nexus-engine fe9c163ed, card Tools, Toolkits, "Remote hands" and runtime route `/v1/nexus/hands/presence` (page `remote-hands-presence.md` there). Shows the switch only; it cannot see provider state. Window check is ENW-PC-6 |
| ENW-34 | **Closest name first**: when a replayed skill step's control is missing, the executor tries the control with the most similar name before asking a model. | ENW-23 measurement | Measured gain on 217 simulated items: 88 % solved with no model call against 42 % (3B model) and 32 % (1.5B). Belongs in the executor that replays skills (NEXUS pack import and replay); the network side only records the finding. Built 2026-12-22 in nexus-database 1493c12: `skill_resolve` (MCP + `Body::skill_resolve`) picks only at similarity >= 0.6 with a 0.15 lead over the runner-up, same role, and stops on irreversible steps or candidates; on the 217 items 156 picked, 0 wrong, 1 stopped, 60 to the model. | done |
| ENW-35 | **Credits for the first answer**: the publisher of the pack that closes a gap first earns contributor credits. | ENW-29 board; contributor credits (PRC-B-31..33) | Not yet. A reward pays for made-up gaps and made-up reports: k keys of one person can ask, answer and confirm. Recommended only once there is real demand and only for reports from accounts with MFA. The moment of closing would have to be recorded, because the board is worked out again from live reports. | deferred: minting credits needs the project owner's decision |
| ENW-36 | **One key, one voice**: a key cannot gain weight, or shut out others, by naming many app versions. | EMB-41 votes; found while building ENW-29 | Yes, a fault in our own votes. Every version label counted as a vote: one key with 32 made-up versions lifted a pack from 0.21 to 0.89, and filled the list of 32 so that reports about a real new version were refused and no update warning could come. | done 2026-12-22 (gateway): the score counts keys, a 33rd version replaces the weakest one. NXDB's signed votes (`serve_votes.rs`) follow the same old rule; its thread is told |
| ENW-37 | **Only your own machines**: remote hands that take tasks only from the machines on the owner's signed device list. | ENW-26; Sheprd fleet log (SHP-N1) | Yes. The list exists already, so nothing is enrolled twice, and removing a lost laptop once also ends what it can do with the other machines' screens, in the middle of a task. | done 2026-12-26 (node: `embodiedhands` `Provider.Requesters`, `p2phands serve --fleet-log --fleet-id [--fleet-label]`) |

Order: ENW-20 (done), then ENW-27 and ENW-22 (own files only), ENW-21 and ENW-26 once the owning threads agree,
ENW-23 and ENW-28 as measurements, the rest as listed. On 2026-12-22 all of these but ENW-28 were built, measured or
decided.

### 5a.1 Cross-language pack acceptance (NXDB-100/101) — partial, 2026-12-23

The shared acceptance boundary is now represented by the byte-identical
`embodied-pack-cross-language-vectors.json` in:

- `nexus-engine/crates/nexus-embodb/tests/data/`
- `nexus-database/crates/nxdb/tests/data/`
- `nexus-p2p-network/P2P-AI-Nodes/Go/embodiedpack/testdata/`

The vectors cover canonical/non-canonical signed heads, zero/negative creation times,
object-vs-array shapes, unknown body/step/action fields, and optional-vs-null action targets.
Both Rust readers now round-trip the signed head through canonical JSON and reject
non-positive `created_at`; their skill importers require object-shaped bodies, steps and
actions and reject unknown fields. The Go reader's head checks already enforced canonical
head text and positive timestamps; its skill action decoder now rejects unknown fields,
arrays and null targets.

**Evidence status:** matching vector tests have been added to NXDB, nexus-embodb and the Go
reader, but these new test runs have not yet been completed. Do not treat the older
2026-12-12 interoperability runs as evidence for this change. Remaining gate: run
`cargo test -p nxdb`, `cargo test -p nexus-embodb`, and
`go test ./...` from `P2P-AI-Nodes/Go`; then run the seven NXDB-92 regression cases
against all three readers and archive the results before closing NXDB-100/101.

## 6. Build order

1. EMB-40/41/42 commons, votes, warnings in the gateway (done 2026-12-12).
2. EMB-46 log on the master + public verifier (done 2026-12-12).
3. EMB-43/47/ENW-2/6/12 scope grammar, revocation list, gateway relay, body directory and provider helper (done
   2026-12-12). The real executor is the nexus desktop's (ENW-PC-3).
4. ENW-1 commons federation (done 2026-12-12), ENW-16 master view, ENW-10 measurement.
5. Design rows as the one-machine faculties they depend on land in nexus-engine.

## 7. Evidence

- [HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1](../../HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1/RUN.md): ENW-26 and two fixes of the ENW-9 relay: whole gateway package (1,734 tests, none failed), the changed areas and the node packages with the race detector. [HistoryTest/runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1](../../HistoryTest/runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1/RUN.md): the same way with the real programs, three machines and a stranger.
- [HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874](../../HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874/RUN.md): ENW-29, ENW-30, ENW-36: whole gateway package (1,726 tests, none failed), the changed areas and the node packages with the race detector. It follows the failed run [2026-12-22_141902Z_embodied-gap-board_822e195](../../HistoryTest/runs/2026-12-22_141902Z_embodied-gap-board_822e195/RUN.md), see that run's note.
- [HistoryTest/runs/2026-12-22_143422Z_enw29-gap-board-sim_90c3874](../../HistoryTest/runs/2026-12-22_143422Z_enw29-gap-board-sim_90c3874/RUN.md): ENW-29 simulation, three settings.
- [HistoryTest/runs/2026-12-12_194540Z_enw10-small-model_93958c4](../../HistoryTest/runs/2026-12-12_194540Z_enw10-small-model_93958c4/RUN.md) and [2026-12-12_201247Z_enw10-small-model_5970811](../../HistoryTest/runs/2026-12-12_201247Z_enw10-small-model_5970811/RUN.md): ENW-10 measurement (Qwen2.5 1.5B/3B on the NEXUS runtime).
- [HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1](../../HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1/RUN.md): pack v2 reader vs the Rust vector, commons v2 checks, consensus (ENW-3/EMB-45/ENW-11/ENW-14), owner bodies (ENW-9), full gateway suite (pass).
- [HistoryTest/runs/2026-12-12_191158Z_embodied-trust_fcbc1cf](../../HistoryTest/runs/2026-12-12_191158Z_embodied-trust_fcbc1cf/RUN.md): ENW-13/5/15 (gateway full suite, node packages; pass). The 190751Z run before it is marked invalid (taken during a rebase).
- [HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae](../../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md): full gateway suite + `embodiedpack`, `embodiedscope`, `receiptlog` (pass).
- [HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae](../../HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae/RUN.md): Rust `nexus-embodb pack-verify` accepts the Go subset (pass).
- [HistoryTest/runs/2026-12-12_182616Z_embodied-hands_b823fc3](../../HistoryTest/runs/2026-12-12_182616Z_embodied-hands_b823fc3/RUN.md): full gateway suite + 11 `TestHands*` relay/e2e tests + `embodiedhands`, `embodiedpack`, `embodiedscope` (incl. master revocation vector), `receiptlog` (pass).
- The private master repository, [HistoryTest/runs/2026-12-12_182850Z_registry_8ae3fd1]: master registry suite with the EMB-47 revocation list, 96/96 (pass).
- [HistoryTest/runs/2026-12-12_183612Z_embodied-federation_0d39593](../../HistoryTest/runs/2026-12-12_183612Z_embodied-federation_0d39593/RUN.md): ENW-1 full gateway suite (pass; see its note about the tree).
- [HistoryTest/runs/2026-12-12_184416Z_embodied-network_71f013d](../../HistoryTest/runs/2026-12-12_184416Z_embodied-network_71f013d/RUN.md): final clean run, full gateway suite + embodied tests (ENW-1/2/6/7/8/12, EMB-43/47) + node packages (pass).
- [HistoryTest/runs/2026-12-12_185550Z_embodied-hands-smoke_dbce501](../../HistoryTest/runs/2026-12-12_185550Z_embodied-hands-smoke_dbce501/RUN.md): real processes on one box: gateway + `p2phands` dry run to done; exec executor stopped by the dead-man lease after 4 steps (pass).
- The private master repository, HistoryTest/runs/2026-12-12_184055Z_web-embodied_edae2aa: ENW-16 page, tsc ok, vitest 322/322, default build carries no Embodied code (pass).
- [2026-12-26_142146Z_embodied-own-machines_6fb645c](../../HistoryTest/runs/2026-12-26_142146Z_embodied-own-machines_6fb645c/RUN.md): ENW-37, remote hands only for the machines on the device list (pass).
- The private master repository, `HistoryTest/runs/2026-12-12_120615Z_registry_dd6c67b`: registry 91/91 incl. the receipt log (pass).

Feature pages: [embodied-commons](../features/embodied-commons.md), [remote-hands scope](../features/embodied-remote-hands-scope.md),
[receipt log verifier](../features/receipt-log-verifier.md).
