# P2P node — Go

Implements [`../spec/NODE-SPEC.md`](../spec/NODE-SPEC.md). Standard library only (module `github.com/shatoshinakamoto/p2p-ai-nodes/go`).

```
go build -o p2pnode ./cmd/p2pnode
go vet ./... && go test ./...
./p2pnode --config node.json [--once] [--print-capabilities] [--version]
./p2pnode --keygen FILE    # make (or read) the identity key in FILE, print its peer id, exit 0
./p2pnode --join-check < gw.p2p-join   # check a gateway join file, print its values as key=value lines
./p2pnode --fleet-op key|show|sync|genesis|add|remove|label ...   # sign your fleet's membership log (docs/commands/p2pnode-fleet.md)
```
`--keygen` (ADR-037 P3, added 2026-12-01) lets setup learn a node's peer id before the node first starts (the gateway's own tools node, `GATEWAY_LOCAL_TOOL_PEERS`). An existing key is read, never replaced; a new one is written owner-only (0600). Only the public peer id is printed.

`--join-check` (ADR-039 M1c, added 2026-12-02) is how `setup.sh --also-join` reads a join file without a JSON parser: setup runs it in the node image with no network, no capabilities and the file on stdin, and checks every printed line again. The enrollment token is printed once on stdout and never in an error (CWE-532).

Package `builtin` (ADR-037 P3b, added 2026-12-01) is the one public entry to the node code: it runs a tools-only node inside another program (the Go gateway's `GATEWAY_SANDBOX=local`), with the token passed in memory, no status listener and the node's own config validation.
Exit codes: 0 ok, 1 runtime failure, 2 bad config. Config: [`../spec/node.example.json`](../spec/node.example.json). Supports independent TLS trust for the gateway (`tls.*`) and provider-local Ollama (`ollama_tls.*`), including CA files, optional client certificates (mTLS), and SHA-256 leaf-certificate pins. Redirects are rejected to prevent prompts, signed commands, or bearer credentials from being forwarded to a different authority. Relative TLS file paths are resolved beside `node.json`. `P2P_REAL_OLLAMA=1` enables the real-Ollama test.
