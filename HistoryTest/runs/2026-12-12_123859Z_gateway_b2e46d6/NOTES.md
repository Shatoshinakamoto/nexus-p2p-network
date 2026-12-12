# Notes for 2026-12-12_123859Z_gateway_b2e46d6

## 2026-12-12 12:45 UTC

All 10 failures are Windows-specific test assumptions. 8 check Unix owner-only mode bits, which Windows does not have (Go reports 0666); other tests and the product's own checks already skip this on Windows. 2 (TestGitHubCatalogExample, TestConnectorCatalog) put a Windows temp path with backslashes unescaped into JSON. These tests stop at the failing line, so anything after it was not exercised on Windows. The run does not show who can read these files on Windows.
