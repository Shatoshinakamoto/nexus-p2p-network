module github.com/shatoshinakamoto/p2p-ai-clients/go

// The client has no dependencies outside the Go standard library (CLAUDE.md section 2: minimize dependencies).
go 1.27.0

// SECURITY: build with Go 1.27.4 or newer. Go 1.27.0-1.27.3 have standard library vulnerabilities
// (net/http, crypto/tls, crypto/x509; govulncheck binary scan 2026-12-05, docs/security/audit-2026-12-05.md
// AUD-P2P-01). The go command fetches this toolchain when the installed one is older (GOTOOLCHAIN=auto).
toolchain go1.27.5
