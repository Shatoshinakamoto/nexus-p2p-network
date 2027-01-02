# Gateway Orchestrator, Dual-Ledger PayDual, Transport Ladder, PeerAdvCap & Diagnostics

Documents the Wave N14 callers and PR `#887` audit fixes across `P2P-AI-Gateways/Go`, `P2P-AI-Desktop`, and the opt-in
Wave N11 admin diagnostics routes.

## 1. Live `dual_ledger` Sync (`NXH-W8-02`)

- **Tauri command (`dual_ledger`):** `P2P-AI-Desktop/app/src-tauri/src/main.rs` delegates via `wait_dag_call` to
  `Admin::dual_ledger()` (`core/src/wait_dag.rs`), which calls `GET /v1/p2p/ledger/dual` over TLS-pinned loopback with a
  `2 MiB` bounded response ceiling (`MAX_DUAL_LEDGER_BODY_BYTES`).
- **Fail-closed error handling:** If the gateway is unreachable or returns HTTP `401`/`403`/`429`/`5xx`, the command
  returns an error or structured `GatewayHttpReply`, and `DualLedgerCard.tsx` enters `"offline"` or `"load_shed"`
  rather than fabricating `"0 receipts"` or claiming `"synced"`.
- **Schema parity:** `GET /v1/p2p/ledger/dual` returns only `DUAL_LEDGER_KEYS` (`supported_chains`,
  `supported_exchanges`, `receipt_count = len(receipts) + len(creditReceipts)`, and admin-only `receipts`). Extended
  fields (`credit_receipt_count`, `index_len`, `credit_receipts`) remain on `GET /v1/p2p/receipts`.

## 2. Pre-Download Physics Card (`NXH-W12-03`)

- `P2P-AI-Desktop/app/src/components/PreDownloadPhysicsCard.tsx` calls `evaluatePreDownloadPhysics`
  (`src/preDownloadPhysics.ts`) and is mounted on `pages/Models.tsx` with the open node's served disk byte total.
- Displays 4-bucket BigInt memory footprint (`weights`, `ssmState`, `hotKv`, `coldSsd`), `16 GiB` NVMe write-buffer
  floor, `FLM-05` `1024 MiB` free OS RAM floor, placement hint, and measured/unmeasured download ETA (never fabricating
  bandwidth speeds). Pure React text nodes (`CWE-79`), zero inline styles, zero polling timers (`CCR-5`).

## 3. Opt-In Orchestrator Board & `.nxu` Delta Verification (`P2P-ORCH-01..07`)

- Controlled by `GATEWAY_ORCHESTRATOR_BOARD` (default **off** -> `404` after auth check; enable with `on`/`1`/`true`).
- Routes in `internal/gateway/subthread_routes.go`, isolated per authenticated caller key (`k.ID`):
  - `GET/POST /v1/p2p/orchestrator/board/messages`
  - `POST /v1/p2p/orchestrator/board/reconcile`
  - `POST /v1/p2p/orchestrator/deltas/verify` (Ed25519 signature verification against caller-supplied trusted peers)

## 4. `paydual` Served Receipts & Opt-In Settlement (`PAY-01..03`)

- `dual_ledger.go` wires `internal/paydual` (`ChainRegistry`, `ReceiptIndex`) into the gateway.
- Served completions call `recordServedDualReceipt` idempotently per job ID (retries add zero duplicate receipts).
- `GET /v1/p2p/receipts` exposes `receipt_count`, `credit_receipt_count`, and `index_len` (admin-only raw lists +
  optional `?receipt_id=` lookup).
- `POST /v1/p2p/payment/settle` enforces `AutoPayEnabled: false` by default (`403` unless explicitly opted in with
  per-tx/session caps) and computes exact `SettleBatch` splits without initiating real on-chain transfers.

## 5. Transport Ladder (`NET-03`) & `peeradvcap` Routes (`NXH-W9-04`, `NXH-W9-10`)

- Admin-only `/v1/admin/mesh/discovery` computes `transport_ladder` via `loopguard.SummarizeTransportLadder` and accepts
  bounded `transport_probes` updates; `TransportLadderCard.tsx` renders active/degraded transports on `Network.tsx`.
- `peer_advcap_routes.go` exposes `/v1/p2p/peers/capabilities`, `/v1/p2p/peers/capabilities/select`, and
  `/v1/p2p/models/umfs-looped-check` (rejecting custom Python plugins per `CWE-94`), plus `filterNodesByAdvCap`.

## 6. Opt-In Admin Diagnostics Routes (`NEXUS_ENABLE_DIAGNOSTICS_CALLERS`)

- Controlled by `NEXUS_ENABLE_DIAGNOSTICS_CALLERS` (default **off** -> `404` after admin auth check; enable with
  `1`/`true`/`on`).
- Admin-only routes in `internal/gateway/wave_n11_pkg_callers.go` (`GET /v1/admin/diagnostics/packages`,
  `POST /v1/admin/diagnostics/{safety,schedule,stage}`) exercise bounded sample inputs across 15 internal Go packages
  (`cpuroute`, `egressguard`, `fairsched`, `mtlspin`, `peeradvcap`, `replayfilter`, `secscan`, `shellsession`,
  `sjfqueue`, `squaregate`, `stageckpt`, `stagegate`, `stagelease`, `trustfilter`, `wanplace`).
- **Scope caveat:** diagnostic sample invocations are NOT production callers. Each package's roadmap row stays open
  until normal gateway/node operation calls it directly.
