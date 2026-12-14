# Notes for 2026-12-12_130429Z_gateway_032ccd4

## 2026-12-12 13:05 UTC

Is TestPlacementFiltersByTrust (failed once in 2026-12-12_125851Z_gateway_032ccd4, TempDir cleanup of plans.jsonl) repeatable on Windows?

## 2026-12-12 13:05 UTC

Repeatable, 20/20 fail. TestPlacementFiltersByTrust (plan_place_test.go, new on main in b74b3d07b) fails only in TempDir cleanup: it never closes the plan journal, so Windows cannot delete plans.jsonl. The file's two other tests have 'defer g.plans.journal.Close()'; this one does not. Test fault, Windows only.
