# Per-project guide: compile, run and test each language in the development space

**Audience:** contributors who finished [contributor-setup.md](contributor-setup.md).
Run every command from the folder shown. Windows users: `python` instead of `python3`; PowerShell syntax for variables
(`$env:NAME = "value"` instead of `NAME=value`). The one-page matrix of the same commands is
[../build-matrix.md](../build-matrix.md).

## 1. Overview

Every project has the same loop: **install dependencies, build, test, run, lint, scan**. Section 2 gives the shared
development values; sections 3-9 give the loop per project; section 10 attaches a native node to a native gateway so you
can see both of your builds work together without Docker.

## 2. Shared development values (INSECURE - DEV ONLY)

These make a gateway run on your own machine. A real deployment takes secrets from a secrets manager and uses TLS
([run-signed-release.md](run-signed-release.md)).

```bash
export GATEWAY_ADMIN_KEY="dev-admin-key-change-me-0123456789"      # 16+ characters, required by every gateway
export GATEWAY_ENROLL_TOKEN="dev-enroll-token-0123456789"          # 16+ characters, what nodes present when they attach
mkdir -p ./.p2p-test/att ./.p2p-test/ws                            # .p2p-test/ is git-ignored
```

## 3. Go gateway (the reference; the one the Docker stack and release run)

Folder `P2P-AI-Gateways/Go`, Go 1.26.

```bash
go mod download
go vet ./... && go test -race ./...          # -race needs a C compiler; drop it if you have none
go build -o gateway ./cmd/gateway            # also: ./cmd/federation-hub
GATEWAY_ATTACHMENT_DIR=./.p2p-test/att GATEWAY_WORKSPACE_DIR=./.p2p-test/ws ./gateway
```

Open another terminal: `curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" http://127.0.0.1:8080/v1/status`.
The gateway listens on `127.0.0.1:8080` by default (`GATEWAY_LISTEN`). Every setting is listed in
[../../P2P-AI-Gateways/SPEC.md](../../P2P-AI-Gateways/SPEC.md) section 1 and in the admin GUI's settings wizard.
Run one test: `go test ./internal/<pkg> -run TestName -v`. Dependencies: `govulncheck ./...`.

To let nodes attach, add (dev only, plain HTTP on loopback):

```bash
GATEWAY_NODE_LISTEN=127.0.0.1:8090 GATEWAY_NODE_KEY_FILE=./.p2p-test/node_key GATEWAY_ID=gw-dev ./gateway
curl -s http://127.0.0.1:8090/v1/node/identity        # shows the gateway's public node key (hex) for nodes to pin
```

A non-loopback node address needs `GATEWAY_TLS_CERT`/`GATEWAY_TLS_KEY` (or `GATEWAY_ALLOW_INSECURE_HTTP=true`,
INSECURE - DEV ONLY).

## 4. Other gateways (removed)

The Python, TypeScript and Rust gateways and NodeBridge were removed on 2026-11-17 (ADR-031); the Go gateway above is the
only gateway. The TypeScript gateway's code is now `decentralized/gateway-core`, built and tested with `npm ci && npm test`
in that folder, and used only by the decentralized gateway.

After any API change run the conformance suite against the Go gateway (add `--gateway go,dts` for the decentralized gateway):
[../commands/gateway-conformance.md](../commands/gateway-conformance.md) (`python P2P-AI-Gateways/conformance/run.py`; see the
command page for the flags).

## 5. Nodes (five languages, one config)

Every node reads the same JSON keys ([../../P2P-AI-Nodes/spec/node.example.json](../../P2P-AI-Nodes/spec/node.example.json),
rules in `P2P-AI-Nodes/spec/NODE-SPEC.md`) and exits 0 (ok), 1 (runtime failure) or 2 (bad config).

| Node | Folder | Install | Build | Test | Run |
|---|---|---|---|---|---|
| Go | `P2P-AI-Nodes/Go` | `go mod download` | `go build -o p2pnode ./cmd/p2pnode` | `go vet ./... && go test ./...` | `./p2pnode --config node.json` |
| Python | `P2P-AI-Nodes/Python` | `python -m pip install -r requirements.txt` (in a venv) | none | `python -m pytest tests` | `python -m p2pnode --config node.json` |
| Rust | `P2P-AI-Nodes/Rust` | cargo fetches | `cargo build --release` | `cargo test` | `cargo run --release -- --config node.json` |
| TypeScript | `P2P-AI-Nodes/TypeScript` | `npm ci` | `npm run build` | `npm test` | `npm start -- --config node.json` |
| C++17 | `P2P-AI-Nodes/CPP` | CMake fetches pinned tarballs | `cmake -S . -B build -G Ninja && cmake --build build` | `ctest --test-dir build --output-on-failure` | `build/p2pnode --config node.json` |

Make a config: copy `node.example.json` to `node.json`, then set `gateway_url`, `gateway_id`, `gateway_public_key_hex`
(from section 3), `enroll_token_file` (a file with the token, mode 0600 or an owner-only folder) and `ollama_url`
(`http://127.0.0.1:11434` for a native Ollama). Run a tiny model: `ollama pull llama3.2:1b`.
All five nodes pass the same shared vectors (`P2P-AI-Nodes/spec/vectors.json`); when you change a wire rule, regenerate with
`python P2P-AI-Nodes/spec/gen_vectors.py` and fix all five.

C++ tip: `-DP2PGPU_FUZZ=ON` builds libFuzzer targets ([../commands/runtime-fuzz-targets.md](../commands/runtime-fuzz-targets.md)).
On Windows with MinGW the C++ node builds without TLS.

## 6. Distributed (sharded) runtime, C++20

Folder `P2P-AI-Distributed/CPP` (needs g++ 12+, CMake 3.20+, Ninja).

```bash
cmake -S . -B build -G Ninja && cmake --build build && ctest --test-dir build --output-on-failure
make test smoke                  # header-only tests and the smoke demo, no dependencies
python tools/interop_test.py     # shared Go/C++ test vectors (read the file header for arguments)
```

Real GGUF models need `-DP2PGPU_WITH_LLAMA=ON` and are covered in [../../P2P-AI-Distributed/CPP/BUILD.md](../../P2P-AI-Distributed/CPP/BUILD.md);
the Docker version is `python scripts/p2p.py docker-sharded` ([docker-environments.md](docker-environments.md) section 9).

## 7. Web app (Next.js)

Folder `P2P-AI-Web/TypeScript`, Node 22+.

```bash
npm ci
npm run typecheck && npm run lint && npm test
npm run build
cp .env.example .env        # edit: ADMIN_EMAIL, ADMIN_PASSWORD (a long unique passphrase), and uncomment GATEWAY_URL plus GATEWAY_ADMIN_KEY to use a gateway
npm run dev                 # http://localhost:3000, this computer only (127.0.0.1)
npm run test:e2e            # Playwright browser tests (run `npx playwright install` once)
```

`ENGINE_MODE=simulated` (the default) needs no gateway and shows a simulated network; set the gateway variables in `.env`
to talk to your section 3 gateway. The database is a local SQLite file (`DB_PATH`); no database server is needed. `.env`
is git-ignored; never commit it.

## 8. Python scripts and tests

`scripts/` is plain Python 3.9+ (standard library). Tests are unittest files: from the repository root run
`python -m unittest discover -s scripts -p "test_*.py"`, or one file, for example `python -m unittest scripts/test_release.py`.

## 9. Lint, format and scan, per language

| Language | Format and lint | Dependency scan |
|---|---|---|
| Go | `gofmt -l .` (must print nothing), `go vet ./...` | `govulncheck ./...` |
| Rust | `cargo fmt --check`, `cargo clippy -- -D warnings` | `cargo audit` |
| TypeScript / web | `npm run lint`, `npm run typecheck` | `npm audit --omit=dev` |
| Python | syntax check through `scripts/lint-all.*` | `pip-audit -r requirements.txt` |
| C++ | build with the project flags (`-Wall -Wextra -Werror`) | review the pinned tarball list |
| Dockerfiles / Compose | `python3 -I scripts/check-dockerfile-pins.py`, `python3 scripts/compose-hardening-check.py` | `trivy config --severity HIGH,CRITICAL .` |
| Whole repository | `gitleaks git --config .gitleaks.toml --redact .` | |

## 10. See your builds work together (no Docker)

1. Terminal 1: start Ollama (`ollama serve`) and pull a small model.
2. Terminal 2: the Go gateway with the node listener (section 3).
3. Terminal 3: your node (section 5) with `gateway_url` `http://127.0.0.1:8090`, the key from `/v1/node/identity` and the
   token file.
4. Create a user key and chat:
   ```bash
   curl -s -X POST -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
     http://127.0.0.1:8080/v1/admin/keys -d '{"name":"me"}'          # the response has the new key; keep it private
   curl -s -H "Authorization: Bearer <that key>" -H 'Content-Type: application/json' \
     http://127.0.0.1:8080/v1/chat/completions \
     -d '{"model":"llama3.2:1b","messages":[{"role":"user","content":"Say hi"}]}'
   ```
   The admin-key request body fields are in [../api-reference.md](../api-reference.md); if the shape differs, the API
   reference wins.
5. When several terminals feel heavy, use Docker instead ([docker-environments.md](docker-environments.md), section 4).

## 11. How it is secure

Same controls as production, relaxed only where labelled: keys are 16+ characters, the node verifies every job's Ed25519
signature, gateway id, expiry and one-time nonce, and the gateway refuses a non-loopback node address without TLS unless you
opt into the insecure flag. The values in section 2 are examples; never reuse them anywhere reachable by others.

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| Node exits 2 | a config value is bad; the message names the key (for example a short token or an `http://` gateway off loopback) |
| Node attaches but gets no work | the gateway may require approval (`GATEWAY_NODE_REQUIRE_APPROVAL=true`): approve it with `POST /v1/admin/nodes/approve`, or turn approval off for local dev |
| `hello refused` in the gateway log | wrong enrollment token or wrong `gateway_id` |
| `401` on every call | the admin or user key is missing from the `Authorization: Bearer` header |
| Port 8080 in use | set `GATEWAY_LISTEN=127.0.0.1:18080` and use that URL |
| Web build fails on Windows paths | run from a short path without spaces, or use WSL 2 |
