# Notes for 2026-12-26_144310Z_gateway_8f94341

## 2026-12-26 14:44 UTC

Read the verdict as partial: every gateway test passed, but TestPublishStopsOnSecretsAndLinks failed under Wine (the exit code of the script did not count it). Wine shows links of the host as normal files; the real Windows run in GitHub Actions decides.
