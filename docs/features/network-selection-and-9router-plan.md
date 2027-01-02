# Network selection, 9Router support and pooled tiers — plan (NSR ids)

Status: plan + first build step (NSR-1 done 2026-12-19). Owner asks of 2026-12-19 (project thread
"Plan network model selection and 9router support").

## 0. What the owner asked

1. nexus-p2p-network must be usable from **9Router** — the owner's fork `Shatoshinakamoto/9router-nexus`
   — including the plain public network and dev orchestration, while keeping 9Router's own UI and
   styling (add to it, don't restructure it).
2. The fork and the **9router tab ported into NEXUS Engine** (`crates/nexus-router9`, `views/Router9.tsx`)
   are **separate products**. Each gets its own network support; no shared code is moved between them.
3. **Free and paid use** of the network through 9Router must work the same in any client that talks
   to 9Router (Claude Desktop, Claude Code, Codex, Cursor, IDEs), with a **crypto payment step built
   into 9Router**.
4. Later: **small devices pool together** through sliced model execution and count as one
   higher-tier device, with proper rate limits and payments.
5. One **unified way to choose** model, tier, peer and orchestration from every chat box: nexus-p2p-ide
   (app + VS Code extension), the web chat, NEXUS Engine chat — and fix today's unclear
   "which model is loaded / which model answered" display.

## 1. What exists today (checked in code, 2026-12-19)

Since 2026-12-26 the rows "Tier steering", "Peer pinning", "Listing tiers" and "What answered" are out of date: see
[client selection](client-selection.md).

| Area | Fact | Where |
|---|---|---|
| Tiers | Default `edge:0,mid:16,apex:64` (`GATEWAY_CLUSTERS=name:minVRAM,...`), plus a special `distributed` tier for split models | gateway `config.go:931,1092`, `core.go:1272` |
| Tier steering | `X-P2P-Cluster` is only read for `distributed`; a normal tier is reached through `X-P2P-Route: custom:TIER[/ENGINE],...` or `climb-up/down`, and `X-P2P-Mode: climb|tiered` | `server.go:2837,3720`, `route_ladder.go` |
| Engine lane | `X-P2P-Engine-Policy`: auto, ollama, nexus, nexus-proxy, nexus-native, nexus-slice, mixed | `engine_routing.go:114` |
| Trust | `X-P2P-Trust` can only raise the key's minimum | `trust.go:116` |
| Combos | Client sends model `combo:<name>` / `combo:auto`; owner defines combos in admin routes; combos are **not** in `/v1/models` | `routing_setup.go`, `routing_combos.go` |
| Peer pinning | **None.** No request field picks a node (by design, CWE-200) | — |
| Listing tiers | **No client route**; `/v1/status` is admin-only. `/v1/models` gives `p2p.clusters` per model; `/v1/peers/capabilities` gives `cluster` per node | `api_models.go:289`, `server.go:2094` |
| What answered | Body `model` = the requested name; `served_model_engine` = engine kind only; tier only via `GET /v1/jobs/{id}`; headers `X-P2P-Job-Id`, `X-P2P-Combo(-Model)` | `server.go:3912,3990,4010`, `served_engine.go` |
| Orchestration | `/v1/agents/runs`, `/v1/runs` (route ladder), `/v1/missions`, `/v1/schedules`, `/v1/foreman/grants`, `POST /v1/nexus/swarm`, `/v1/nexus/council`; Dev-Orchestrator is a gateway role (EXPERIMENTAL) | `server.go:1558-1616`, `docs/features/dev-orchestrator.md` |
| Limits | Per IP 20 rps/40 burst, per key 5 rps/10 burst, 4 concurrent, 1M tokens/month default; per-combo rpm and tokens/hour | `config.go:932`, `routing_combos.go:86` |
| Money | Credits are "credits with no money". `dual_ledger.go` (crypto settlement prefs: chains, exchanges, auto-pay flag) exists but is **not wired** into any request path | `credits.go`, `dual_ledger.go` |
| Sliced models | Two-stage admin-approved plans (`head_driver.go`), admin-written pipelines (`sharded_pipelines.go`), auto layer cover (`nxm_plans.go`, admin only, not used in routing), swarm 1 head + 1-4 stages (opt-in). **Nothing pools small nodes into a virtual higher tier.** | gateway |
| IDE chat | Plain model `<select>` from `/v1/models`; engine policy + route in a separate Routing panel; never sends `X-P2P-Cluster/Mode/Trust` | nexus-p2p-ide `ChatView.tsx:302`, `RoutingPanel.tsx`, `vscode-extension/src/gateway/routing.ts:90` |
| Web chat | P2P-AI-Web `/app`: model + project select only; server sends only `X-P2P-Mode` from config | `P2P-AI-Web/.../app/app/page.tsx:135`, `src/lib/gateway.ts:108` |
| NEXUS Engine chat | Model list from Ollama/runtime tags; separate "Mode" and "Tier" bars only stored and echoed (no routing reads them); proxy answers echo the requested model; documented `x-nexus-upstream` header is never set; no loaded-model indicator in Chat | nexus-engine `claude-ui/src/views/Chat.tsx`, `crates/nexus-proxy/src/routes/state.rs:427`, `chat.rs:997`, `upstream.rs:59` |
| 9Router fork | No network support before NSR-1 | 9router-nexus |
| NEXUS Engine 9router tab | No link to the network | nexus-engine `crates/nexus-router9` |

## 2. One selection model for every client

All clients describe a request with the same **selection record**. It maps 1:1 onto gateway
headers, so no new gateway concept is needed for the first steps.

| Field | Values | Gateway wire |
|---|---|---|
| `model` | catalogue id, `combo:<name>`, `combo:auto`, or `auto` (NSR-9) | body `model` |
| `tiers` | ordered tier names (max 8) | `X-P2P-Route: custom:t1[/lane],t2...` |
| `route` | `climb-up` / `climb-down` (cheapest-first / strongest-first) | `X-P2P-Route` |
| `engine` | auto, ollama, nexus, nexus-proxy, nexus-native, nexus-slice, mixed | `X-P2P-Engine-Policy` (+ per step) |
| `mode` | climb / tiered | `X-P2P-Mode` |
| `trust` | public / trusted / private (raise only) | `X-P2P-Trust` |
| `pool` | one tier name (NSR-14) or `distributed` (split-model pool), later `pooled:<group>` (NSR-20) | `X-P2P-Cluster` |
| `peer` | a peer the user picked (NSR-12, opt-in, never node names in answers) | `X-P2P-Peer` (new) |
| `orchestration` | none / agent-run / route-ladder run / mission / swarm / council / dev-orchestrator slot | chooses the endpoint |
| `budget` | free-only / paid allowed up to N per request and per day (NSR-30) | `X-P2P-Budget` (new) |

**Text form** (for any client that can only send a model string, e.g. Claude Desktop through 9Router):
`<model>#key=value,...` — `#` cannot appear in a gateway model id, so it never collides. Built in
9Router as NSR-1, e.g. `nexus-p2p/qwen2.5:7b#tier=mid|apex,engine=nexus-native,trust=trusted`.

**Precedence:** per-request text form > client headers > saved connection defaults > gateway defaults.

### 2.1 The picker every chat box shows (same layout everywhere)

One compact control next to the prompt, in each app's own style:

1. **Model** — grouped: *Network models* (with the tiers that have them, from `/v1/models` `p2p.clusters`),
   *Combos*, *Local*, *Remote providers*. An **Auto** entry at the top.
2. **Where** — Auto · Cheapest first · Strongest first · Pick tiers… · Split-model pool · (later) Pooled tier · Pick peer…
3. **Engine** — Auto · Ollama · NEXUS (proxy / native / slice) · Mixed.
4. **Privacy** — Public · Trusted · Private.
5. **Work type** — Chat · Agent run · Route-ladder run · Mission · Swarm · Council · Dev-Orchestrator.
6. **Cost** — Free only · Paid allowed (shows the cap) — see section 4.

A **"served by" line** under each answer: model actually used, tier, engine, free/paid and cost — read
from the answer (NSR-6). Hidden details (node names) are never shown.

### 2.2 Fixing "which model is loaded / used" in NEXUS Engine (NSR-15..18)

- NSR-15: one source of truth for the chat model: `conv.model` only; `config.chat.defaultModel` is used
  only when a conversation is created; remove the silent auto-switch (show a banner + one-click switch).
- NSR-16: a **loaded-model chip** in Chat from `/api/ps` (proxy + runtime), refreshed on focus and
  after each turn; shows Loading / Loaded / Not loaded.
- NSR-17: proxy sets `x-nexus-upstream` (ollama | runtime | remote:<connection>) and `x-nexus-served-model`
  on every answer, and answers carry the served model, not the requested one; turns store both.
- NSR-18: the Mode/Tier bars either drive routing (runtime `quality_tier` read in the proxy) or are
  relabelled as preferences; no control that does nothing.

Built 2026-12-21 (nexus-engine main bd8d5bc9): NSR-15 banner + one-click switch, new chats start on the Settings
default when served; NSR-16 Loaded / Loading / Not loaded chip from the proxy's `/api/ps` (focus, after each answer,
30 s); NSR-17 proxy headers `x-nexus-upstream` (ollama | runtime | mock) and `x-nexus-served-model`, stored per turn
and shown in the turn header and inspector; NSR-18 relabelled as "Mode preference" / "Tier preference" (the proxy
stores them, routing does not read them yet). `remote:<connection>` upstream labels wait for remote connections in
the proxy.

## 3. 9Router support

### 3.1 The fork (9router-nexus) — separate product

| Id | Item | Status |
|---|---|---|
| NSR-1 | `nexus-p2p` provider: gateway URL + key per connection, `#selector` → X-P2P-* headers, allow-listed client X-P2P-* passthrough, live catalogue with tiers in names, add-connection fields, local 400 on bad selector, https unless loopback | **done 2026-12-19** (9router-nexus `open-sse/services/nexusP2p.js`, `executors/nexus-p2p.js`) |
| NSR-2 | Edit routing defaults on an existing connection (today only on add) | built 2026-12-21 (9router-nexus PR #3, d93103d: Edit connection modal) |
| NSR-3 | "Served by" for network answers: keep `served_model_engine`, `X-P2P-Job-Id`, `X-P2P-Combo-Model` through translation; show in 9Router's request log | built 2026-12-21 (PR #3: "NEXUS network" box in request details: job, served model, engine, combo, cost, chain, receipt) |
| NSR-4 | Combos from the gateway listed as models (the gateway route `GET /v1/combos` exists since 2026-12-26, NSR-11) | built 2026-12-26 ([9router-nexus PR 12](https://github.com/Shatoshinakamoto/9router-nexus/pull/12): combos of the gateway and `auto` in the model list) |
| NSR-5 | Network tiers as 9Router "virtual models" (e.g. `nexus-p2p/auto#route=climb-up`) offered in the model picker so clients that only pick from a list can still choose a tier | built 2026-12-21 (PR #3: `combo:auto#route=climb-up/climb-down`, `#distributed`, `<model>#tier=<T>`, capped at 300 rows) |
| NSR-6 | 9Router combos can mix network + other providers (fallback to network when a paid cloud key is out of quota) — works today with NSR-1 model ids; add a doc example + test | built 2026-12-26 ([9router-nexus PR 12](https://github.com/Shatoshinakamoto/9router-nexus/pull/12): a combo falls back from a cloud provider to the network; example and test) |
| NSR-7 | Dev orchestration through 9Router: an "Agent run" mode that forwards to `/v1/agents/runs` with the same selector; streamed run events into the 9Router log | built 2026-12-26 ([9router-nexus PR 12](https://github.com/Shatoshinakamoto/9router-nexus/pull/12): agent runs through `/v1/agents/runs` with the same selector) |
| NSR-8 | Gateway sign-in with the universal identity (OAuth AS already in the gateway: `/authorize`, `/token`) instead of pasting a key | built 2026-12-26 ([9router-nexus PR 12](https://github.com/Shatoshinakamoto/9router-nexus/pull/12): sign-in in the browser with PKCE, renewed tokens, sign-out on delete; the gateway names its account services on `GET /v1/sign-in` and the account service knows the client `9router`) |

### 3.2 NEXUS Engine 9router tab — separate product

| Id | Item | Status |
|---|---|---|
| NSR-40 | `nexus-p2p` provider entry in `registry/router9-providers.json` (Rust `nexus-router9`), same selector grammar, own code (no import from the fork) | built 2026-12-21 (nexus-engine 2057aa0e: `network: true` providers, `src/p2p.rs` selector -> X-P2P-* headers, catalogue entry `nexus-p2p`) |
| NSR-41 | Router9 tab: network section with gateway URL, defaults, live catalogue; uses the tab's existing styles | built 2026-12-21 (P2P network badge, `network_defaults` field, selector help; models listed via the existing List models) |
| NSR-42 | Warm-pool planner skips network models (nothing to load locally) and the benchmark can include them | built 2026-12-21 (pool refuses network models; benchmark `network_models`, up to 6) |

### 3.3 Gateway work the clients need

| Id | Item | Status |
|---|---|---|
| NSR-9 | `model: "auto"` — gateway picks a model for the task (from fit cards / experience store) | built 2026-12-26 ([client selection](client-selection.md)): the largest chat model that is expected to answer in time, from fit cards and measured speeds. The experience store is not used: its records are per mission task type, which a chat does not have |
| NSR-10 | `GET /v1/tiers` for any key: tier names, order, min VRAM, how many peers now (counts only) | built 2026-12-26 ([client selection](client-selection.md)) |
| NSR-11 | `GET /v1/combos` for any key: combo names + member count (not members' nodes) | built 2026-12-26 ([client selection](client-selection.md)); a combo the key cannot use is left out |
| NSR-12 | Opt-in peer choice: `X-P2P-Peer: <peer public id>` from `/v1/peers/capabilities`; gateway setting `GATEWAY_PEER_PICK` = `off`, `trusted` or `all` (default off); refused for private/anonymous peers | built 2026-12-26 ([client selection](client-selection.md)): `peer_id` in the capability list; private nodes, nodes that joined without a token and federation members cannot be picked |
| NSR-13 | Answers carry `served` = {model, tier, engine, paid, cost} in the last chunk and headers (`X-P2P-Served-Model`, `X-P2P-Served-Tier`); never node names | built 2026-12-26 ([client selection](client-selection.md)): `served` = {model, tier, engine, paid, cost_micro_usd} on all six chat routes, plus both headers |
| NSR-14 | `X-P2P-Cluster: <tier>` accepted as a single-step custom route (clients already send it) | built 2026-12-26 ([client selection](client-selection.md)); an unknown tier is refused with 400 |

## 4. Free and paid use, with a crypto payment step in 9Router

Builds on the existing ZettaBlock/Kite-inspired plan (`docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md`
section 3, `P2P-NEXT-PAY-01..04`, RLC-07..08) and keeps the internal credit ledger (`contributor-credits.md`,
"credits, no money", dual local copies) exactly as it is. Owner decision 2026-12-19: **support all 13 chains
first** (Ethereum, Polygon, Arbitrum, Optimism, Base, Avalanche, KiteL1, BNB Smart Chain, Sui, Solana,
zkSync Era, Linea, Scroll), not one stablecoin.

### 4.1 Audit of the existing PAY code (2026-12-19)

| Claim | What the code does | Fix |
|---|---|---|
| PAY-01 "Ed25519 co-signed receipts" — Done | Gateway `/v1/p2p/receipts` and Desktop `LocalDualLedger::record_receipt` only checked that the signature fields were **non-empty**; any key could store forged receipts. `GET /v1/p2p/ledger/dual` showed **every** receipt to any key | **Gateway fixed 2026-12-19**: both signatures verified over a versioned canonical string (`NEXUS-DUAL-RECEIPT-v1`), shape checks, replay refused (409), list admin-only (`dual_ledger.go`, `dual_ledger_verify_test.go`). **Desktop core fixed the same day** (NSR-35, `DualReceipt::verify`), both verify one shared signed vector |
| PAY-01/02 "dual ledger + auto-pay + batch settlement" — Done | Data structures and a stand-alone match route; nothing is tied to a chat request, receipts live in memory only (lost on restart, one gateway replica) | Wire into the request path (NSR-33), persist |
| PAY-02 "Agent Passport" — Done | `AgentPassport::charge` returns a formatted text `"x402 chain=... micro_usd=..."`; no wallet, no signature, no payment | Real allowance signing (NSR-32) |
| PAY-03 "13 chains" — Partial | Name lists only; no RPC, no transfer, no confirmation | Chain adapters (NSR-36) |

Status in the roadmap table should read PAY-01 Partial, PAY-02 Partial until NSR-32/33 land.

### 4.2 Design

Principle: **free stays the default and works with no wallet.** Paid capacity is an opt-in; no money moves
except inside a spending allowance the person set and approved themselves (the existing "explicit purchase
agreement" and "human-set spending caps" of the PAY plan).

- NSR-30 **Budget header**: 9Router (per connection) sends `X-P2P-Budget: free` or
  `max=<micro_usd>;day=<micro_usd>;chains=<id,...>`. Free capacity never asks for payment.
  **Built 2026-12-21** for prepaid sessions (gateway `pay_session.go` `payBudgetMax`: `max` enforced before a draw,
  `free` refuses every priced draw, `day`/`chains` shape-checked; 9Router PR #5 sends `max=<per-request cap>` on
  every session job). Per-job x402 payments keep their cap on the client, which checks the signed quote.
- NSR-31 **Quote (x402)**: a paid-only request gets HTTP 402 with a gateway-**signed** quote: price in
  micro-USD, accepted chains + asset per chain, pay-to address per chain, expiry, quote id, job binding.
  **Built 2026-12-19** (opt-in, `pay_quotes.go`, [pay-quotes.md](pay-quotes.md)): quote route + key route,
  all 13 chains mapped to CAIP-2, USD-pegged assets only, one-time use; the 402 answer on the chat path comes with NSR-33.
- NSR-32 **Network wallet in 9Router** (fork only, its own UI page in 9Router's style): the person creates or
  imports a **spending wallet** that holds only what they fund it with, and signs an **Agent Passport**
  (owner key, max spend, expiry, allowed chains). Within the passport 9Router pays a verified quote on the
  chain the person ranked first that the quote accepts, then retries the request with the payment proof.
  A quote above the per-request cap, past the day cap or past the passport is **not paid**: the client gets a
  clear "budget reached" error and the dashboard shows it. Keys: encrypted at rest with the 9Router secret
  (or OS keychain), never logged, never sent anywhere but as signatures.
  **Built 2026-12-20** in 9router-nexus PR #2: Network Wallet page + `open-sse/services/nexusPay.js` +
  `src/lib/networkWallet.js` (EVM chains, EIP-3009; key sealed AES-256-GCM in its own 0600 files; quote and
  receipt must be signed by the pinned gateway key). Gateway side: EVM price-list entries carry the token's
  EIP-712 domain; shared receipt vector `testdata/pay-receipt-vector.json`. Solana added 2026-12-21 (NSR-36); Sui waits for an x402 scheme.
- NSR-33 **Gateway settlement**: wire `dual_ledger.go` into chat answers: one co-signed receipt per paid job
  (both parties keep a copy, as the PAY plan says), session-end batch settlement when the passport allows it,
  payouts split to contributors (`distribute_payment`), credits unchanged (hybrid mode). Persist receipts.
  **Built 2026-12-20** (opt-in, `pay_settle.go`, [paid-jobs.md](paid-jobs.md)): `X-P2P-Pay: paid` on chat, 402 quote,
  x402 facilitator verify + settle (upfront), gateway-signed receipts in an fsync'd ledger, `refund_due` when the job
  fails, own-key receipt list. **2026-12-21 NSR-33b built**: node co-signed served records (`job_attest_v1`,
  `pay_served.go`) and contributor payout split with `GET /v1/p2p/pay/payouts`. **Same day NSR-33c/d/e built**:
  payouts marked paid (`pay_paid.go`), prepaid sessions = one settle for many jobs with a refund_due at close
  (`pay_session.go`), co-signing for nodes on other replicas (relay and failover node sessions). 9Router wallet
  sessions merged the same day (9router-nexus PR #5).
- NSR-33f **Cross-operator settlement for federated paid jobs** (decided by the thread 2026-12-21 on the owner's
  standing "pick the recommended option and keep moving" rule; the owner can change it with one setting). Options:
  1. **Hub keeps it all** (`GATEWAY_PAY_FEDERATION_PAYOUT=operator`, **default**, the behaviour before): a member's
     answer is not co-signed; price and fee stay with the hub operator, who settles with member operators outside
     the gateway. Nothing is owed to another operator by the ledger.
  2. **Owed to the member operator** (`member`, **recommended when hubs and members agree to it**, built): the member
     signs the paid answer with its federation identity key (the key it proved when it joined), the hub checks it and
     records the price as owed to payout key `fed-<member id>`; the hub keeps its fee; the member operator pays its
     own contributors. The hub can verify everything it credits.
  3. Owed to the member's contributor directly (node signature passed through): **not built**. The hub can not tell
     whether a node key on another operator's gateway is a real node, and contributor accounts are per gateway.
  4. Split by a percentage between hub and member: **not built**; the hub's fee already is the hub's share, set per
     hub in its price list.
  Default stays option 1 because a hub should not start owing money to other operators until both sides agreed; the
  safest switch is per hub and needs paid jobs on. Built in `pay_federation.go`
  ([paid-jobs.md](paid-jobs.md), [federation-member.md](federation-member.md)).
- NSR-33g **Refund for a streamed answer that breaks off** (open, for the owner to decide, 2026-12-22): a paid job counts as
  answered as soon as its first words have gone out. When the node is lost or the gateway stops after that, there is no
  `refund_due` record, and a prepaid session keeps the price. Options: leave it (the client has a part of the answer, and
  the missing `served` record shows such jobs), or record a refund whenever no `served` record follows. The second one is
  fairer to the client, but a client could leave just before the end of every answer and ask for the money back, so it
  must only count when the node or the gateway broke off, not the client.
- NSR-34 **Fair limits**: paid requests have their own rate/concurrency budget so paying never starves free use.
- NSR-35 **Desktop core** (`crypto_ledger.rs`): verify the same canonical receipt signatures — **done 2026-12-19** (with `ring`; also fixed zkSync Era / KuCoin wire names that disagreed with the gateway).
- NSR-36 **All 13 chains**, built as three chain families so every chain is real, not a name in a list:
  - **EVM** (11 chains: Ethereum 1, Polygon 137, Arbitrum One 42161, Optimism 10, Base 8453, Avalanche C 43114,
    BNB Smart Chain 56, zkSync Era 324, Linea 59144, Scroll 534352, KiteL1 — chain id taken from Kite's published
    network list at build time): stablecoin transfer by EIP-3009 `transferWithAuthorization` where the token
    supports it, plain ERC-20 `transfer` otherwise; confirmations per chain.
  - **Solana**: SPL token transfer.
  - **Sui**: Coin transfer.
  - Each adapter: RPC URL per chain from config (no hard-coded third-party RPC keys), receipt-index cache so
    payment checks stay off the inference path, testnet mode for CI.
  **Status 2026-12-21:** EVM family built with NSR-32 (EIP-3009 only). **Solana built**: gateway quotes carry
  `feePayer`, `tokenProgram`, `decimals` and the quote id as `memo` (this repo, `pay_quotes.go`); the 9Router
  wallet signs the x402 exact SVM transaction with an HKDF-derived Ed25519 key (9router-nexus PR #4, aa4302f;
  byte-identical to `@solana/web3.js`). **Sui not buildable yet**: x402 has no Sui exact scheme, so Sui stays
  quoted but unpaid until one is published. Plain ERC-20 `transfer` fallback and per-chain confirmations are
  facilitator work (the x402 facilitator settles), not 9Router work.
- NSR-37 **Exchanges** (12 in the PAY registry): price quoting only at first (public ticker APIs); no custody,
  no trading from 9Router.
  **Built 2026-12-21** (gateway `pay_prices.go`): non-pegged price list assets take a `price_feed` over the 12
  exchanges' public tickers (hosts fixed in code), median of fresh answers with a spread check, amount rounded up,
  rate shown in `extra.usdPrice`. 10 of 12 answered live from the cloud; Binance and Bybit refuse that location.
  No 9Router change needed: the wallet caps on the signed USD price and pays the signed amount.
- **Prices and fees (recorded defaults, owner can change)**: each provider node sets its own rate card (the PAY
  plan's per-1M-token / per-tool-call / per-GPU-second cards); consumers filter by max rate (existing
  `ConsumerRateFilter`); gateway fee **0 by default**, an operator setting.
- Security: quotes signed by the gateway and checked before paying (never pay an address from an unsigned
  answer, CWE-345); caps enforced in 9Router and again at the gateway; every payment audited with job id
  (NIST AU-2/AU-10); spending wallet separate from the person's main wallet; chain RPC over TLS only.

## 5. Pooled small devices as a higher tier (NSR-20..27)

Goal: several small peers that together hold a big model's layers act as one virtual device in a
higher tier, with one rate limit and one bill.

| Id | Item | Status |
|---|---|---|
| NSR-20 | **Pool group** record: members, model, layer split, summed VRAM, measured tokens/s, health; created by the gateway from `nxm_slices` (reuse `nxm_plans.go` greedy cover) — opt-in `GATEWAY_POOLED_TIERS=on` | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `Build`; gateway `nxm_slices` / `GATEWAY_POOLED_TIERS=on` wiring pending) |
| NSR-21 | **Tier placement**: a group joins the tier its summed VRAM *and* measured speed qualify for (speed gate so a slow pool never claims apex); shows in `/v1/tiers` as `pooled` count | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `PlaceTier`; `/v1/tiers` `pooled` HTTP wiring pending) |
| NSR-22 | **Routing**: normal chat requests can land on a group like a node (route ladder, engine lane `nexus-slice`); the head member runs the request through the stages (generalise `head_driver.go` past 2 stages + streaming) | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `PlanGroupRoute`, `BuildStagePipeline`, `ValidateStreamChunk`, `EncodeStreamFrame` covering multi-stage >2 hops, trust isolation, and monotonic netstring stream frames; live gateway route-ladder and C++/Go multi-stage `head_driver.go` + streaming wiring pending) |
| NSR-23 | **Failure**: a member leaving fails the group fast; request replans to another node/group (`failover_wait.go`) | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `RecordMemberDeparture`; live `failover_wait.go` gateway replan wiring pending) |
| NSR-24 | **Rate limits**: per-group concurrency = min of members; per-key limits unchanged | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `MaxConcurrency`; gateway rate-limiter wiring pending) |
| NSR-25 | **Credits/payments split**: tokens credited to members in proportion to layers × time; paid jobs split the same way (NSR-33 receipts per member) | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `SplitCredits`, 128-bit largest-remainder; gateway credit/NSR-33 receipt wiring pending) |
| NSR-26 | **Trust**: a group's trust = lowest member trust; private requests never go to mixed-trust groups | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/poolgroup` `CanRoutePrivate`/`EligibleForTrust`; gateway router wiring pending) |
| NSR-27 | **Measure first** (owner rule: build only on measured gain): bench a 3×8 GB pool vs one 24 GB node on the same model before turning it on by default | open |

## 6. Order of work

1. NSR-1 (done) → NSR-3, NSR-2, NSR-5 in the fork.
2. Gateway NSR-10, NSR-13, NSR-14, NSR-11 (small, unblock every client's picker and "served by").
3. Clients: IDE app + VS Code (picker of 2.1), P2P-AI-Web chat, NEXUS Engine NSR-15..18.
4. NEXUS Engine 9router tab NSR-40..42.
5. Payments: gateway + Desktop receipt fix (done) → NSR-31, NSR-33 → NSR-32 + NSR-36 EVM family → Solana, Sui → NSR-37.
6. Pooled tiers NSR-20..27, gated on NSR-27 measurements.

## 7. Security notes

- All selectors are allow-list parsed and rebuilt (CWE-20, CWE-113); peer pinning is opt-in and never reveals
  node identities in answers (CWE-200); plain http only to loopback gateways (CWE-319).
- Payments: no money moves without a user-signed allowance and a gateway-signed quote; caps are enforced in
  9Router and again at the gateway; every payment is audited.
- Following these practices is not a compliance certification; formal assessment is separate.
