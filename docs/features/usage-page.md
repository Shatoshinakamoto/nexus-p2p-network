# Usage page and tokens-saved ledger (B4)

Added 2026-12-12 as batch B4 of the tool-triage plan
(`/mnt/project-files/brainstorm-tool-triage/pass-2/pass-2-perspectives-and-plan.md`). Ideas taken from ccusage and
OmniRoute (KPI tiles, a calendar heatmap) and from Caveman ("count tokens, not dollars"). No code was copied from them.

## 1. Overview

The desktop app's **Usage** page (gateway and both roles) shows what the gateway was used for and what the network
saved, in one place:

- **This month:** input (prompt) and output (completion) tokens over every key, requests, and how many keys sent them.
- **Cached prompt tokens:** shown as "not measured". Nodes do not report prompt-cache hits yet, so the page says so
  instead of showing a made-up zero.
- **A year of daily use** as a calendar heatmap (one column per week, one row per UTC weekday), with a hover title
  per day and a per-month table for screen readers.
- **The week's top models and keys** (from the existing hourly history).
- **Tokens saved:** tokens NEXUS nodes reported saving by packing prompts, plus the tool output that the gateway's
  tool-output reducers ([tool-output-reducers.md](tool-output-reducers.md)) kept out of agent runs, with the top ten
  keys.

Everything is counted in tokens. The network has no prices, so nothing on the page is a bill.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Usage page (React)
  participant R as Desktop core (Rust, usage.rs)
  participant G as Go gateway
  P->>R: gateway_usage(dir)
  R->>G: GET /v1/admin/usage/summary?days=365 (admin key)
  R->>G: GET /v1/admin/usage/history?hours=168 (admin key)
  G-->>R: month totals, daily totals, saved ledger / hourly buckets, top models and keys
  R-->>P: cleaned, bounded Usage object
```

**Gateway (`P2P-AI-Gateways/Go/internal/gateway`):**

| Piece | File | What it does |
|---|---|---|
| Daily totals | `usage_summary.go` (`addDay`, `dayView`), `admin_observe.go` | Every finished request already adds to the hourly history; it now also adds to a per-UTC-day total (tokens, requests). At most 366 days are kept and older days are dropped when a new day starts. |
| Persistence | `admin_observe.go` (`adminHistoryFile.Days`) | With `GATEWAY_ADMIN_HISTORY_FILE` set, the daily totals are saved next to the hourly history and the audit trail (field `days`: UTC day start in Unix seconds -> `{tokens, requests}`). On load, a day that is not a whole UTC day, lies in the future or outside the window, or has negative numbers is dropped. |
| Month totals | `usage_summary.go` (`monthTotals`) | Sums this month's prompt and completion tokens and requests over every key in the key store. |
| Saved ledger | `usage_summary.go` (`noteToolSaved`, `savingsView`), `nexus_receipts.go`, `agent_runs_exec.go` | When a reducer shortens a tool result in an agent run, the bytes saved are added to the run's key for this month. NEXUS receipts already add the tokens a node reported saving. The view sums both and lists the top ten keys. |
| Route | `admin_ui.go`, `admin_scopes.go` | `GET /v1/admin/usage/summary[?days=1..366]` (default 365) for admin keys and RS-2a observe keys. |
| Per-key view | `nexus_receipts.go` (`nexusUsage`) | `GET /v1/usage` for a key adds `tool_output_bytes_saved` and `tool_output_tokens_saved_est` when its runs saved anything this month. |

Tool output is measured in bytes. The token figure is an estimate: bytes / 4, rounded up. B3's real-output corpus
(99,275 bytes of stdout and stderr, 39,578 o200k_base tokens) has about 2.5 bytes per token, so bytes / 4
under-counts tokens on test and build logs. The real saving is likely higher than the page shows.

**Desktop:**

| Piece | File | What it does |
|---|---|---|
| Rust | `P2P-AI-Desktop/core/src/usage.rs` | Calls both routes with the admin key, fails closed when a required part is missing, turns NaN, infinite or negative numbers into 0, cleans and cuts strings, keeps at most the newest 366 days and ten keys, and treats a missing `replica_only` as true. |
| Tauri | `P2P-AI-Desktop/app/src-tauri/src/main.rs` | `gateway_usage(dir)`. |
| Page | `app/src/pages/Usage.tsx`, `app/src/usage.ts` | KPI tiles, the SVG heatmap (5 levels from the quartiles of active days), ranked lists, and the saved panel. `usage.ts` is pure logic with unit tests. |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A year of history becomes a record of who did what | The daily totals hold numbers only, with no key, model or text. The per-key ledger covers this month only. | CWE-359, NIST AU-11 |
| Prompts or tool output leak into an admin view | Only counts are kept. No prompt, answer, tool argument or model text is stored. | CWE-200, CWE-532 |
| Unbounded growth | At most 366 days (pruned on write and on load), ten keys in the top list, and a month sum over keys the store already holds. | CWE-400, CWE-770 |
| An edited or damaged history file injects odd values | Day rows are range-checked on load. The file keeps its 8 MiB cap and owner-only atomic write. | CWE-20 |
| A user reads other keys' usage | The summary route is admin or observe only (allow-listed GET). A key sees only its own ledger, on `/v1/usage`. | CWE-639, NIST AC-3 |
| Hostile key ids or model names in the page | Rust cleans and cuts every string, and React renders them as text. The smoke test uses a key id `<img src=x onerror=...>` and a model `<i>m</i>`. | CWE-79, ASVS V5.3.3 |
| The admin key reaches the webview | It stays in Rust. The page gets the parsed result only. | CWE-522 |
| Inline styles weaken the CSP | The heatmap uses SVG attributes and Tailwind classes only. | ASVS V14.4 |

## 4. How to use it

1. Open the desktop app with a gateway setup folder (role **Gateway** or **Both**).
2. Choose **Usage** in the sidebar. Turn on **Refresh every 5 s** to watch it live.
3. To keep daily totals across restarts, set `GATEWAY_ADMIN_HISTORY_FILE` (see
   [gateway-admin-gui.md](gateway-admin-gui.md)). Without it, the heatmap starts empty after each restart.
4. To fill the reducer part of the ledger, turn on `GATEWAY_TOOL_OUTPUT_REDUCERS` (for example `all`).

The same data without the app:

```sh
# SECURITY: the admin key is read from a file and never typed on the command line (CWE-214).
curl --cacert tls/ca/ca.pem -H "Authorization: Bearer $(cat secrets/admin_key)" \
  "https://127.0.0.1:8090/v1/admin/usage/summary?days=30"
```

```json
{
  "month": {"period": "2026-12", "prompt_tokens": 812000, "completion_tokens": 204000, "total_tokens": 1016000,
            "requests": 1290, "keys_used": 3},
  "cached_prompt_tokens": null,
  "bucket_s": 86400,
  "days": [{"start": 1797033600, "tokens": 40210, "requests": 12}],
  "days_replica_only": false,
  "saved": {"period": "2026-12", "nexus_tokens_saved": 51000, "nexus_tokens_original": 204000,
            "tool_output_bytes_saved": 160000, "tool_output_tokens_saved_est": 40000, "tokens_saved": 91000,
            "top_keys": [{"key_id": "k0123456789", "nexus_tokens_saved": 51000,
                          "tool_output_tokens_saved_est": 30000, "tokens_saved": 81000}],
            "replica_only": true}
}
```

`days` is oldest first and includes empty days. `?days=0` or `?days=367` returns 400 `days must be 1..366`.

## 5. Dependencies

There are no new dependencies. The gateway uses the Go standard library only. The desktop uses what it already
had: react 19.3.1, lucide-react 1.66.0 (the `ChartColumn` icon) and serde_json in Rust. No CVE lookup was needed
because nothing was added.

## 6. Limitations and known risks

- **Per replica.** Daily totals live in each gateway replica's memory and history file. With a shared admin view
  (Redis), `days_replica_only` is true: the heatmap shows this replica's traffic only. Month totals come from the key
  store and cover every replica.
- **The saved ledger is in memory and per replica.** It restarts at zero when the gateway restarts, and
  `replica_only` is always true.
- **NEXUS savings are what nodes reported.** The gateway validates the receipt's shape and bounds but cannot prove
  the numbers. The owner decided on 2026-12-12 that they earn contributor credits only as an opt-in:
  `GATEWAY_CREDITS_NEXUS_SAVED` (default off), bounded so one request never earns more than with it off
  ([contributor-credits.md](contributor-credits.md) section 2). The usage page itself only shows them, and the
  tool-output reducer savings never earn credits (they are the gateway's own work, not a node's).
- **Cached prompt tokens are not measured.** They need nodes to report cache hits.
- **The tool-output token figure is an estimate** (bytes / 4). It under-counts on dense logs (see section 2).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "this gateway does not offer this page yet" | The gateway has no `/v1/admin/usage/summary` (404). Update the gateway. |
| The heatmap is empty after a restart | `GATEWAY_ADMIN_HISTORY_FILE` is not set. Set it to a path on a persistent volume. |
| "Tokens saved" is 0 | No NEXUS node answered this month, and reducers are off (`GATEWAY_TOOL_OUTPUT_REDUCERS=off`) or no agent run used exec tools. |
| 400 `days must be 1..366` | The `days` query is out of range. |
| 403 on the route | The key is not an admin or observe key. |

## 8. Test evidence

- Gateway: `TestUsageSummaryRoute`, `TestUsageDaysWindow`, `TestUsageDaysLoadRejectsOdd`, `TestUsageDaysPersist`,
  `TestToolSavedLedger`, `TestSavedTopKeysBounded`, and `TestAgentRunReducesToolOutput` (ledger on `/v1/usage`).
- Desktop core: `usage::tests` (3).
- Desktop app: `tests/usage.test.ts` (9) and the ui-smoke check "Usage: month tiles, cached not measured, year
  heatmap, top models, tokens saved; hostile key stays text (B4)".
- HistoryTest runs (commit 64761af9, cloud):

| Run | What | Result |
|---|---|---|
| [2026-12-12_154244Z_gateway_64761af](../../HistoryTest/runs/2026-12-12_154244Z_gateway_64761af/RUN.md) | `go test ./... -count=1`, every gateway package | pass: 11 packages passed, 0 failed |
| [2026-12-12_154552Z_desktop-core_64761af](../../HistoryTest/runs/2026-12-12_154552Z_desktop-core_64761af/RUN.md) | desktop core `cargo test` | pass: 219 passed, 0 failed (usage 3/3) |
| [2026-12-12_154643Z_desktop_64761af](../../HistoryTest/runs/2026-12-12_154643Z_desktop_64761af/RUN.md) | desktop `tsc`, `npm test`, build, ui-smoke | pass: 57/57 unit, 84/84 smoke |
