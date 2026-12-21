# Exchange ticker hosts for paid-network prices (NSR-37)

## What it is

The fixed list of public exchange APIs the gateway may read to price paid-network quotes in tokens that are not
USD-pegged. It is the map `payExchanges` in `P2P-AI-Gateways/Go/internal/gateway/pay_prices.go`, read by the price
refresher that starts when `GATEWAY_PAY_QUOTES=on` and the price list (`GATEWAY_PAY_QUOTES_FILE`) has at least one
`price_feed`. See [pay-quotes](../features/pay-quotes.md).

It is an **egress allow-list**: the operator's price list can only choose an exchange **name** and two symbols
(`^[A-Z0-9]{2,10}$`, quote `USD`/`USDT`/`USDC`). Hosts and paths are constants in code, redirects are refused and
TLS verification stays on, so no configuration can point the gateway at another host (CWE-918).

## Format

Go map: exchange name -> `{host, path(base, quote), parse(answer)}`. Answers are read with a 5 s timeout and a
64 KiB cap; numbers are kept as text and parsed with `math/big`.

## Entries

All entries were added 2026-12-21 for NSR-37 (thread "Plan network model selection and 9router support"; owner
asked to support the 12 exchanges of the ZettaBlock/Kite PAY registry, 2026-12-19). Each is the exchange's documented
public market-data endpoint; no API key, no account, read-only. Checked live from the cloud CI host 2026-12-21.

| Exchange | Host | Path | Why / note |
|---|---|---|---|
| coinbase | `api.exchange.coinbase.com` | `/products/{B}-{Q}/ticker` | bid/ask/price; USD markets |
| binance | `api.binance.com` | `/api/v3/ticker/bookTicker?symbol={B}{Q}` | bid/ask; answers HTTP 451 from restricted locations (its terms) |
| kraken | `api.kraken.com` | `/0/public/Ticker?pair={B}{Q}` | bid/ask/last; USD markets; uses XBT for BTC |
| okx | `www.okx.com` | `/api/v5/market/ticker?instId={B}-{Q}` | bid/ask/last |
| bybit | `api.bybit.com` | `/v5/market/tickers?category=spot&symbol={B}{Q}` | bid/ask/last; answers HTTP 403 from blocked countries |
| kucoin | `api.kucoin.com` | `/api/v1/market/orderbook/level1?symbol={B}-{Q}` | bid/ask/last |
| gate_io | `api.gateio.ws` | `/api/v4/spot/tickers?currency_pair={B}_{Q}` | bid/ask/last |
| bitfinex | `api-pub.bitfinex.com` | `/v2/ticker/t{B}{Q}` (or `t{B}:{Q}` for long symbols; USDT is `UST`) | bid/ask/last; USD markets |
| htx | `api.huobi.pro` | `/market/detail/merged?symbol={b}{q}` (lower case) | bid/ask/close |
| bitget | `api.bitget.com` | `/api/v2/spot/market/tickers?symbol={B}{Q}` | bid/ask/last |
| mexc | `api.mexc.com` | `/api/v3/ticker/bookTicker?symbol={B}{Q}` | bid/ask |
| crypto_com | `api.crypto.com` | `/exchange/v1/public/get-tickers?instrument_name={B}_{Q}` | bid/ask/last; USD markets |

Recorded answers for each live in `P2P-AI-Gateways/Go/internal/gateway/testdata/pay-prices/` (Binance and Bybit from
their API docs, since both refuse the recording host).

## Changing entries

- Add, move or remove a host only in code, with a test fixture of a real answer, a row here (date, reason), a
  CHANGELOG and SECURITY-LOG entry, and review by a maintainer. Never make the host configurable.
- Before listing an exchange in a price list, the operator must check that the exchange's terms allow API use
  where the gateway runs.

## Risks of misconfiguring it

- Making a host or path configurable would turn the refresher into an SSRF primitive (CWE-918).
- A single source (`min_sources: 1`) lets one wrong or manipulated exchange set the price; keep at least 2.
- Only USDT/USDC-quoted sources would hide a stablecoin de-peg; include USD-quoted exchanges.
