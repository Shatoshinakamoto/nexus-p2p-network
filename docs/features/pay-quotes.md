# Paid network quotes (x402, NSR-31)

## 1. Overview

Free use of the NEXUS P2P network stays the default and needs no wallet. When a person chooses paid capacity,
their client needs a price it can trust **before** any money moves. With `GATEWAY_PAY_QUOTES=on` the gateway
gives a **signed price quote** for one job, in the shape of the open [x402 v2](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md)
`PaymentRequired` object, so standard x402 clients understand it and NEXUS clients (9Router network wallet,
NSR-32; Desktop app) can also check the gateway's signature.

This is step NSR-31 of [network-selection-and-9router-plan.md](network-selection-and-9router-plan.md). It only
**prices** jobs. Paying, proving payment and settling with receipts is NSR-33 (`takeQuote` and
`writePaymentRequired` are the hooks it will use). Nothing here moves money.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Client (9Router wallet)
  participant G as Gateway
  C->>G: GET /v1/p2p/pay/quote-key  (pin the key once)
  C->>G: POST /v1/p2p/pay/quotes {model, max_prompt_tokens, max_completion_tokens}
  G->>G: price = rate card(tokens) + gateway fee, amount per chain, sign NEXUS-PAY-QUOTE-v1
  G-->>C: x402 v2 PaymentRequired (accepts[] + extension nexus-quote = signed quote)
  C->>C: verify signature + expiry, check own spending caps (NSR-32)
  Note over C,G: NSR-33: pay on one accepted chain, retry with proof, gateway takeQuote() once
```

- **Price**: the operator's rate card (`rate_card` in the price list, the same `ProviderRateCard` strategies as
  `dual_ledger.go`) applied to the token limits, plus `gateway_fee_micro_usd` (default **0**). Node rate cards
  replace the default card when NSR-33 routes a job to a node that publishes one. A price of 0 answers
  `{"x402Version":2,"free":true}`.
- **Amount**: USD-pegged assets (stablecoins) convert 1:1: 1 micro-USD = 10^(decimals-6) atomic units. Any other
  asset (a EUR coin, SOL, ETH, ...) needs a `price_feed` (NSR-37, `pay_prices.go`): the gateway reads public ticker
  APIs of the exchanges you name (from the 12 in the PAY registry) in the background, takes the **median** of the
  fresh answers and rounds the amount **up**. An option whose feed has too few fresh answers, or answers that
  disagree by more than `max_spread_bps`, is left out of that quote; if no option is left the route answers 503
  `pay_price_unavailable`. Every option of a quote is converted from **one dated copy of the rates** (OMS-N1), so a
  refresh that lands halfway cannot mix old and new rates. The rate used is shown in the option's `extra.usdPrice`,
  `extra.priceSources` and `extra.ratesAsOf` (UTC time of the oldest answer behind it)
  (not signed: the signed amount and USD price already fix what is paid). The quote's TTL locks the rate: settlement
  checks the signed quote, not today's price.
- **Chains**: all 13 supported chains map to a CAIP-2 network id:

  | Chain | Network | Family |
  |---|---|---|
  | ethereum, polygon, arbitrum, optimism, base, avalanche, bnb_smart_chain, zksync_era, linea, scroll | `eip155:1`, `:137`, `:42161`, `:10`, `:8453`, `:43114`, `:56`, `:324`, `:59144`, `:534352` | EVM |
  | kite_l1 | `eip155:2366` (Kite AI mainnet, docs.gokite.ai, checked 2026-12-19) | EVM |
  | solana | `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` | Solana |
  | sui | `sui:mainnet` | Sui |

- **Signature**: Ed25519 over `"NEXUS-PAY-QUOTE-v1\0"` followed by these lines joined with `"\n"`: quote_id,
  gateway_id, key_id, job_hash, model, max_prompt_tokens, max_completion_tokens, price_micro_usd, fee_micro_usd,
  issued_at, expires_at, number of accepts, then one line per accept `network|asset|payTo|amount|maxTimeoutSeconds`.
  `job_hash` = SHA-256 hex of `key_id\nmodel\nmax_prompt_tokens\nmax_completion_tokens`. A shared vector for
  other languages is in `P2P-AI-Gateways/Go/internal/gateway/testdata/pay-quote-vector.json`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or edited price / pay-to address | Every field signed; gateway self-verifies before answering; clients pin the key from `/quote-key` | CWE-347, CWE-345, NIST SC-13 |
| Quote key reused for plans or node commands | Own key file; same path or same key value as node, plan or federation key stops the start | NIST SP 800-57 Pt 1 s5.2 |
| Replay of an old or someone else's quote | 128-bit CSPRNG id, 30-600 s expiry, bound to the asking key and job hash, one-time `takeQuote` | CWE-294, CWE-338 |
| Malformed input | Strict JSON (unknown fields refused), model allow-list, token limits 1-2,000,000, per-family address formats | CWE-20, ASVS V5.1 |
| Price maths overflow | Rate and fee checked against overflow; amount conversion overflow-checked | CWE-190 |
| Memory exhaustion | At most 10,000 open quotes, expired ones pruned, 503 past the cap; 4 KiB request body | CWE-770, CWE-400 |
| Feature probing | Auth before the on/off answer; off = 404 | CWE-200 |
| Leaking internals | 500 without details; reason only in the log | CWE-209 |
| Audit | Each quote logged with key id, quote id, price, expiry; never key material | NIST AU-2, AU-12 |
| Price feed used to reach other hosts | Exchange hosts are constants in code ([pay-price-exchanges](../files/pay-price-exchanges.md)); operators pick only symbols (`^[A-Z0-9]{2,10}$`, quote USD/USDT/USDC); redirects refused; TLS verification on | CWE-918, CWE-601 |
| One exchange lies or breaks | Median of >= `min_sources` fresh answers; option dropped when (max-min)/median > `max_spread_bps`; answers older than `max_age_s` ignored | CWE-345, CWE-636 |
| Hostile ticker answer | 64 KiB cap, 5 s timeout, numbers kept as text then parsed by `math/big`, 0 < price < 10^12, crossed book falls back to last trade; bodies never logged | CWE-400, CWE-20, CWE-681, CWE-117 |
| Payee short-changed by rounding / overflow | Amount rounded up; must fit u64 (Solana, Sui) or uint256 (EVM), else the option is dropped | CWE-190 |

Writing code this way does not by itself make the gateway compliant with any standard; that needs an assessment.

## 4. How to use it

1. Create the price list (example values; the addresses are placeholders you replace with your own):

   ```json
   {
     "rate_card": {"strategy": "per_token_linear", "input_per_1m_micro_usd": 200000, "output_per_1m_micro_usd": 800000},
     "gateway_fee_micro_usd": 0,
     "accepts": [
       {"chain": "base", "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "asset_symbol": "USDC",
        "decimals": 6, "pay_to": "0x<your-receiving-address>", "usd_pegged": true,
        "eip712_name": "USD Coin", "eip712_version": "2"}
     ]
   }
   ```

   Keys: `rate_card.strategy` is `free`, `per_token_linear`, `per_token_block`, `flat_per_run` or
   `hybrid_token_and_tool` (tool-call and sandbox-second prices can't be known before a job runs). `accepts`
   holds 1-32 entries, one per chain+asset; `decimals` 6-18; `asset_symbol` 1-16 letters, digits or dots. EVM entries also need `eip712_name` and
   `eip712_version`: the token contract's EIP-712 domain (USDC on Base: `USD Coin` / `2`; read `name()` and
   `version()` on the token if unsure). Payers sign EIP-3009 transfers over that domain; quotes carry it in
   `extra.name` / `extra.version`. It is not part of the signed quote string, but a changed value only makes the
   payer's signature invalid for the token named in the signed `asset`, it can not redirect money.
   Solana entries (NSR-36, 2026-12-21) also need `fee_payer`, the facilitator's sponsor public key that pays the
   network fee, and `token_program` (`spl-token` or `token-2022`, the mint's owner program), e.g.
   `{"chain": "solana", "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "asset_symbol": "USDC",
   "decimals": 6, "pay_to": "<your-solana-address>", "usd_pegged": true, "fee_payer": "<facilitator-sponsor>",
   "token_program": "spl-token"}`. The quote's Solana option then carries `extra.feePayer`, `extra.tokenProgram`
   (program id), `extra.decimals` and `extra.memo` = the quote id, which the payer puts in the transaction's Memo
   instruction (x402 `exact` SVM). These two keys are refused on other chains. Like the EIP-712 domain, they are not
   in the signed quote string: a changed fee payer or program only makes the transaction fail; the signed `pay_to`,
   `asset` and amount decide where money goes. Sui has no x402 `exact` scheme yet, so Sui options are quoted but
   payers cannot settle them until one is published.

   Assets that are not USD-pegged (NSR-37, 2026-12-21) set `"usd_pegged": false` and a `price_feed`:

   ```json
   {"chain": "solana", "asset": "So11111111111111111111111111111111111111112", "asset_symbol": "SOL",
    "decimals": 9, "pay_to": "<your-solana-address>", "usd_pegged": false,
    "fee_payer": "<facilitator-sponsor>", "token_program": "spl-token",
    "price_feed": {"sources": [{"exchange": "coinbase", "base": "SOL", "quote": "USD"},
                               {"exchange": "kraken", "base": "SOL", "quote": "USD"},
                               {"exchange": "okx", "base": "SOL", "quote": "USDT"}],
                   "min_sources": 2, "max_spread_bps": 100, "max_age_s": 90}}
   ```

   | Key | Type | Default | Allowed | Meaning |
   |---|---|---|---|---|
   | `price_feed.sources` | list | (required) | 1-6 entries, no duplicates | tickers to read |
   | `sources[].exchange` | string | (required) | `coinbase`, `binance`, `kraken`, `okx`, `bybit`, `kucoin`, `gate_io`, `bitfinex`, `htx`, `bitget`, `mexc`, `crypto_com` | exchange (host fixed in code) |
   | `sources[].base` | string | (required) | `^[A-Z0-9]{2,10}$` | the exchange's symbol for the token (e.g. `SOL`, `EURC`; Kraken uses `XBT` for BTC) |
   | `sources[].quote` | string | (required) | `USD`, `USDT`, `USDC` | quote currency, counted as USD (see limitations) |
   | `price_feed.min_sources` | int | min(2, sources) | 1..sources | fresh answers needed; **keep >= 2** |
   | `price_feed.max_spread_bps` | int | 100 (1 %) | 1-2000 | widest allowed disagreement |
   | `price_feed.max_age_s` | int | 90 | 10-600 | how old an answer may be |
   | `price_refresh_s` (top level) | int | 30 | 10-300 | how often all tickers are read |

   `usd_pegged: true` with a `price_feed`, or `false` without one, stops the start. On EVM chains the token must
   support EIP-3009 (e.g. EURC); plain ERC-20 tokens such as WETH can't be paid with x402 `exact`.
2. Set `GATEWAY_PAY_QUOTES=on`, `GATEWAY_PAY_QUOTE_KEY_FILE=/var/lib/gateway/quote.key` (created 0600) and
   `GATEWAY_PAY_QUOTES_FILE=/etc/gateway/prices.json`; optionally `GATEWAY_PAY_QUOTE_TTL` (30-600, default 120).
   See [gateway-compose.md](../configuration/gateway-compose.md).
3. Ask for a quote:

   ```bash
   curl -s -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"model":"qwen2.5:7b","max_prompt_tokens":1000,"max_completion_tokens":500}' \
     https://gateway.example/v1/p2p/pay/quotes
   ```

### Units

Row DSV-80. Work that is not counted in tokens is priced per unit. Add the units you sell to the price list; what is missing is free:

```json
"units": {"gib_day": 500, "gib_sent": 2000, "compute_minute": 300, "page": 100, "output_second": 1500}
```

Prices are millionths of a US dollar for one unit, at most 1,000,000,000.

| Unit | One of it is | Charged today by |
|---|---|---|
| `page` | a web page that was read | [web-research.md](web-research.md) |
| `gib_day`, `gib_sent` | a GiB kept for a day; a GiB sent | quotes only |
| `compute_minute` | a minute of computing | quotes only |
| `output_second` | a second of sound or video | quotes only |

```bash
curl -s "$GW/v1/p2p/pay/unit-prices" -H "Authorization: Bearer $KEY"
curl -s "$GW/v1/p2p/pay/unit-quotes" -H "Authorization: Bearer $KEY" \
  -d '{"units":[{"unit":"page","quantity_milli":20000}],"max_micro_usd":5000}'
```

`quantity_milli` is the amount in thousandths (20000 = 20 pages). Each position is rounded up to a whole millionth, once. Above
`max_micro_usd` the answer is 402 `budget_exceeded` and no quote is made.

It is the same signed quote as for a chat job, with the model name `nexus-units` and no tokens. Its `job_hash` is the SHA-256 of
`NEXUS-PAY-UNITS-v1`, a zero byte, `key_id`, a new line, the route the quote is for (or nothing), and one line
`unit|quantity_milli|price` for each position. The answer lists the positions, so a client can compute the hash again (CWE-345).
A quote for one route pays nothing on another.

Work is paid with `X-P2P-Pay: paid` (the whole price first; `refund_due` when it fails) or `X-P2P-Pay: session` (piece by piece from a
prepaid balance, only for pieces that were done). Without this header nothing is ever charged.

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/rand`, `crypto/sha256`, `encoding/base64`). No new modules,
so no new CVE surface; `govulncheck ./...` covers the standard library of the Go toolchain in use.

## 6. Limitations & known risks

- Prices only; no payment, proof check or receipt yet (NSR-33). Do not advertise paid capacity until NSR-33 lands.
- Open quotes live in memory: a restart or another gateway replica forgets them, so `takeQuote` refuses them
  (fails closed: the client asks again).
- Stablecoin peg is taken as 1 USD; a de-pegged token would be priced wrong. List only assets you accept at par.
- Price feeds count USDT and USDC quotes as USD. Mix in USD-quoted sources (Coinbase, Kraken, Bitfinex,
  Crypto.com) so the spread check catches a de-pegged quote coin.
- Binance and Bybit refuse some locations (HTTP 451 / 403, their own terms); from such a host they never answer.
  Check you may use an exchange's API where the gateway runs before listing it.
- Prices are read from public APIs without keys and are subject to their rate limits; 30 s refresh with up to
  6 sources per asset stays far below them.
- One gateway-wide rate card until node rate cards are wired (NSR-33).

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 404 `pay_quotes_off` | `GATEWAY_PAY_QUOTES` is not on |
| Start error "only USD-pegged assets" | Set `usd_pegged: true` only for stablecoins; remove volatile assets |
| Start error "must hold its own key" | Quote key file shares a path or seed with the node/plan/federation key |
| 400 on quote | Body must be exactly `{model, max_prompt_tokens, max_completion_tokens}`, tokens 1-2,000,000 |
| 503 `pay_quotes_busy` | 10,000 quotes open; retry after the TTL |
| 503 `pay_price_unavailable` | every option needs an exchange price and none is fresh or they disagree; log lines `pay price read failed exchange=... reason=...` and `pay quote option skipped` say which |
| Start error "needs a price_feed" | asset has `usd_pegged: false` without `price_feed` |
| Log `reason=http_451` / `http_403` | exchange refuses this host's location; remove it from `sources` |

## 8. Test evidence

- DSV-80 units (`pay_units_test.go`): [gateway](../../HistoryTest/runs/2026-12-26_151143Z_gateway_4a2783a/RUN.md).

- `pay_quotes_test.go`: price list validation, sign/verify/tamper/expiry/one-time use, overflow and cap, 402
  header, key separation, route on/off, shared vector. Run: [HistoryTest/runs/2026-12-19_125018Z_gateway_9a26ced](../../HistoryTest/runs/2026-12-19_125018Z_gateway_9a26ced/RUN.md).
- NSR-37 exchange price feeds (`pay_prices_test.go`, 9 tests + an opt-in live read): [HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23](../../HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23/RUN.md), live [HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23](../../HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23/RUN.md).
