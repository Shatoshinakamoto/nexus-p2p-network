module github.com/shatoshinakamoto/p2p-ai-nodes/go

go 1.27.0

require (
	github.com/klauspost/compress v1.20.5
	github.com/pion/logging v0.2.4
	github.com/pion/turn/v4 v4.1.4
	github.com/quic-go/quic-go v0.65.0
	// golang.org/x/net/dns/dnsmessage: the LAN discovery DNS parser and builder (lanfind/, 2026-12-07).
	golang.org/x/net v0.62.0
	// golang.org/x/sys/windows: AppContainer start of the workspace toolkit (internal/node/toolhost_windows.go).
	golang.org/x/sys v0.50.0
)

require (
	github.com/pion/dtls/v3 v3.1.16 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/stun/v3 v3.1.7 // indirect
	github.com/pion/transport/v4 v4.1.3 // indirect
	github.com/pion/transport/v5 v5.0.0 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
)

toolchain go1.27.4
