# Notes for 2026-12-22_102856Z_security-scan_8a2c70a

## 2026-12-22 10:38 UTC

Secret scan: no leaks in 2,910 commits (was 2, then 4 after NBS-35 landed). SAST gate: 2 new findings left, both gosec G115 on P2P-AI-Nodes/Go/sharestore/filecid.go:53, owned by the community sharing work and not changed here; the Semgrep finding on benchprov/stop_windows.go is now in the baseline. The 13 'no longer found' lines come from this container's gosec failing to import math/rand/v2 for internal/node, not from the code.
