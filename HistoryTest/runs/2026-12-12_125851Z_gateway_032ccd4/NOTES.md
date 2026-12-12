# Notes for 2026-12-12_125851Z_gateway_032ccd4

## 2026-12-12 13:02 UTC

Re-checks 2026-12-12_123859Z_gateway_b2e46d6 (10 Windows-only test failures) after PR 721.

## 2026-12-12 13:05 UTC

The 10 Windows failures of 2026-12-12_123859Z_gateway_b2e46d6 are fixed (PR 721). One other test fails. TestPlacementFiltersByTrust (plan_place_test.go, new on main in b74b3d07b) fails only in TempDir cleanup: it never closes the plan journal, so Windows cannot delete plans.jsonl. The file's two other tests have 'defer g.plans.journal.Close()'; this one does not. Test fault, Windows only. Repeat: 2026-12-12_130429Z_gateway_032ccd4 (20/20 fail).
