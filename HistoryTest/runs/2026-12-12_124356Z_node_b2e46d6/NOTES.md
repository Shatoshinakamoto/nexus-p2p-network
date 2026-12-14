# Notes for 2026-12-12_124356Z_node_b2e46d6

## 2026-12-12 12:45 UTC

TestPunchTCPPathWhenUDPBlocked 5/5 pass. TestRunWritesReport 5/5 fail in TempDir cleanup only, after its assertions passed: the test calls os.Chdir into its temp folder and never leaves, and Windows cannot delete the current folder. t.Chdir would restore it.
