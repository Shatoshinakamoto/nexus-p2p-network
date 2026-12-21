# Exchange ticker fixtures (NSR-37)

Answers of each exchange's public ticker API for ETH, read by `pay_prices_test.go` so the parsers are tested
without network access. Recorded 2026-12-21 11:21Z from the cloud CI host with `curl` (no API key; public market
data only). URLs are the ones in `pay_prices.go` (`payExchanges`).

| File | Source |
|---|---|
| coinbase, kraken, okx, kucoin, gate_io, bitfinex, htx, bitget, mexc, crypto_com | live answer, 2026-12-21 |
| binance | shape from the Binance Spot API docs (`GET /api/v3/ticker/bookTicker`); live call refused HTTP 451 (restricted location) from the recording host |
| bybit | shape from the Bybit v5 docs (`GET /v5/market/tickers?category=spot`); live call refused HTTP 403 (country block) from the recording host |

Prices are market data, not secrets. Replace a file only with a fresh real answer and note the date here.
