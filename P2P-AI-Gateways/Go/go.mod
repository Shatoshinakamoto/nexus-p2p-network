module github.com/p2p-network-gpu/p2p-ai-gateway

go 1.27.0

// SECURITY: build with Go 1.27.4 or newer. Go 1.26.0-1.26.10 have standard library vulnerabilities that reach
// the gateway and the account service (govulncheck, 2026-11-17; docs/SECURITY-LOG.md). The go command
// fetches this toolchain when the installed one is older (GOTOOLCHAIN=auto).
toolchain go1.27.4

require (
	github.com/alicebob/miniredis/v2 v2.40.0
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/redis/go-redis/v9 v9.23.0
	github.com/shatoshinakamoto/p2p-ai-nodes/go v0.0.0
	go.yaml.in/yaml/v3 v3.0.6
	// golang.org/x/sys: Windows DACL checks of the account service's files (internal/accounts/perms_windows.go).
	golang.org/x/sys v0.50.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/pion/dtls/v3 v3.1.16 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/stun/v3 v3.1.7 // indirect
	github.com/pion/transport/v4 v4.1.3 // indirect
	github.com/pion/transport/v5 v5.0.0 // indirect
	github.com/pion/turn/v4 v4.1.4 // indirect
	github.com/quic-go/quic-go v0.65.0 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	github.com/yuin/gopher-lua v1.1.1 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
)

replace github.com/shatoshinakamoto/p2p-ai-nodes/go => ../../P2P-AI-Nodes/Go
