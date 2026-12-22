# Notes for 2026-12-22_172022Z_teleport_6f0a523

## 2026-12-22 17:50 UTC

One step failed, and not in the part this run is about: TestOldUploadCopiesAreRemovedAtStart of the gateway module (P2P-AI-Gateways/Go/internal/gateway) ended with 'race detected during execution of test'. Gateway.Close read the main HTTP server while Gateway.Serve stored it in another goroutine without the lock. The test came to main shortly before with commit fad0b24db and runs into it in about one of 30 runs (1 of 60 and 1 of 20 repetitions here, on this commit). Corrected in server.go with the commit after this run: the field is stored and read under the lock, 400 repetitions pass. Every other step passed: 76 Go packages, 1082 and 12 Python tests, govulncheck, DCO, gitleaks, the SAST gate with 0 new findings, and all of the row's own checks. A complete replay on the corrected commit follows.

## 2026-12-22 17:50 UTC

Correction of the note above: the go jobs passed 63 of 64 packages with tests (39 in P2P-AI-Nodes/Go, 22 in P2P-AI-Gateways/Go, 2 in P2P-AI-Clients/Go); the 64th is the gateway package that failed. '76' was counted wrongly from lines that repeat.
