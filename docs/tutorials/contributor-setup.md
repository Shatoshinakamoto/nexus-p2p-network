# Contributor setup: get the code to compile, build and test

**Audience:** someone who has just cloned the repository and wants a working development space.
**Time:** 20-40 minutes plus downloads. **Next:** [language-dev-guide.md](language-dev-guide.md) for one project at a time.

## 1. Overview

P2P-AI is a monorepo of five kinds of project, in five languages. You do not need every toolchain: install only what
the part you change needs (section 3). A first check that proves your machine works is section 6.

```
P2P-AI/
├── P2P-AI-Gateways/      Go (reference), Python, TypeScript, Rust gateways + conformance suite
├── P2P-AI-Nodes/         compute-supplier nodes: Go, Python, Rust, TypeScript, C++
├── P2P-AI-Distributed/CPP/   C++20 layer-sharded inference runtime
├── P2P-AI-Web/TypeScript/    Next.js web app
├── deploy/               Dockerfiles, Compose stacks, peer-node and gateway products, presets
├── scripts/              build/lint/test/release/test-runner scripts
└── docs/                 documentation (you maintain it with every change)
```

## 2. Before you start

1. Read [../../CLAUDE.md](../../CLAUDE.md) and [../../CONTRIBUTING.md](../../CONTRIBUTING.md). Every change needs
   security comments, tests, a CHANGELOG entry and (for a security change) a SECURITY-LOG entry.
2. Fork the repository on GitHub, then clone **your fork**:
   ```bash
   git clone https://github.com/<you>/P2P-AI.git && cd P2P-AI
   git remote add upstream https://github.com/Shatoshinakamoto/nexus-p2p-network.git
   git switch -c my-change
   ```
3. Use a normal user account. Nothing in the build needs `sudo`/Administrator except installing toolchains and
   Docker itself.

## 3. Which toolchain for which project

| You change | Install | Version the repository needs |
|---|---|---|
| Go gateway, `deploy/ingress` | Go | `go 1.26` (see `P2P-AI-Gateways/Go/go.mod`); a C compiler for `go test -race` |
| Go node | Go | `go 1.22` or newer (`P2P-AI-Nodes/Go/go.mod`) |
| Python gateway / node, scripts | Python | 3.12 or newer (scripts also run on 3.9+) |
| TypeScript gateway / node | Node.js + npm | Node 20+ (node), 22+ recommended |
| Web app | Node.js + npm | Node 22+ (it uses the built-in `node:sqlite`) |
| Rust gateway / node | Rust via rustup (cargo, clippy, rustfmt) | stable, edition 2021 |
| C++ node (C++17), distributed runtime (C++20) | CMake 3.20+, Ninja, g++ 12+ or clang or MSVC; OpenSSL 3 for TLS | |
| Anything Docker | Docker Engine or Docker Desktop with Compose v2 (2.17+) | |
| Real models, native node | Ollama | optional; the Docker stacks bring their own |
| Secret scan before you push | gitleaks (config: `.gitleaks.toml`) | recommended |

## 4. Install the toolchains

### 4.1 Windows 11

Open PowerShell as your normal user (winget asks for elevation itself when needed):

```powershell
.\scripts\setup-toolchains.ps1              # installs Go, rustup, CMake, Ninja, MinGW-w64, Node.js LTS, Python 3.12, vcpkg libs
.\scripts\setup-toolchains.ps1 -VerifyOnly  # later: check without changing anything
```

Open a **new** terminal afterwards so the new PATH applies. Install Docker Desktop (WSL 2 backend) yourself if you want the
Docker stacks. Known Windows limits: the MinGW C++ build has no OpenSSL, so the C++ node builds without TLS there
(use WSL 2 or Linux for TLS); `go test -race` needs MinGW's gcc on PATH.

### 4.2 Linux (apt or dnf) and macOS (Homebrew)

```bash
bash scripts/setup-toolchains.sh
```

Debian/Ubuntu by hand, if you prefer:

```bash
sudo apt-get install -y git build-essential cmake ninja-build libssl-dev python3 python3-venv nodejs npm
# Go and Rust: use the official installers so you get the versions above (apt's Go is usually too old)
```

RHEL / UBI / Fedora: `sudo dnf install -y git gcc gcc-c++ make cmake ninja-build openssl-devel python3 nodejs npm`.

Docker on Linux: install Docker Engine and add yourself to the `docker` group (or use rootless Docker/Podman).

### 4.3 Check what you have

```bash
python scripts/p2p.py doctor        # reports installed development tools
```

## 5. Network access your build needs

| Step | Downloads from | If it is blocked |
|---|---|---|
| `go mod download`, `cargo fetch`, `npm ci`, `pip install` | the language registries (module proxy, crates.io, npm, PyPI) | use your company mirror (`GOPROXY`, `CARGO_REGISTRIES_*`, `npm config set registry`, `pip --index-url`); the lockfiles still pin and hash-check every package |
| C++ CMake configure | `github.com` archive tarballs, each pinned by SHA-256 | a mirror must serve byte-identical files, or the hash check fails (that is the control working) |
| Docker image builds | Docker Hub / registries (bases pinned by digest) and the Debian/Ubuntu snapshot archive | build once on a machine with access, then `docker save` / `docker load` |
| Model download | `registry.ollama.ai` | only needed for real-model runs; the mock-Ollama stack needs no model |

## 6. First build and test (proves your setup)

Start with the smallest useful check, the Go gateway:

```bash
cd P2P-AI-Gateways/Go
go vet ./... && go test ./...          # add -race when you have a C compiler
go build -o gateway ./cmd/gateway
```

Then everything your machine can build:

```bash
cd ../..                                # repository root
bash scripts/build-all.sh               # Windows: .\scripts\build-all.ps1
bash scripts/lint-all.sh                # Windows: .\scripts\lint-all.ps1
bash scripts/test-all.sh                # Windows: .\scripts\test-all.ps1
```

The `*-all` scripts discover each project by its build manifest (`go.mod`, `Cargo.toml`, `CMakeLists.txt`,
`package.json`, requirements files) and report what they skipped, so a missing toolchain skips that project instead of
failing the whole run. Flags and variables: [../../scripts/README.md](../../scripts/README.md).

Python projects: use one virtual environment per project so dependencies never mix.

```bash
cd P2P-AI-Nodes/Python
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt && python -m pytest tests
```

## 7. Everyday workflow

1. `git switch -c <topic>`; change code, add tests (a malicious-input test for anything that parses input).
2. Run the checks for the project you touched ([language-dev-guide.md](language-dev-guide.md)), then `scripts/lint-all.*`.
3. Docs: update `docs/CHANGELOG.md` (newest first), the feature/command/config page, and `docs/README.md` for a new page.
   Security changes also go in `docs/SECURITY-LOG.md`.
4. Scan before you push:
   ```bash
   gitleaks git --config .gitleaks.toml --redact .
   govulncheck ./...            # in a Go module
   npm audit --omit=dev         # in a Node project
   pip-audit -r requirements.txt
   cargo audit
   ```
5. If you touched a Dockerfile: `python3 -I scripts/check-dockerfile-pins.py` (base images by digest, OS packages from the
   snapshot) and `python3 scripts/compose-hardening-check.py` for Compose files.
6. Push your branch to your fork and open a pull request against `main`. Merge `main` into your branch first: the tops of
   `CHANGELOG.md` and `SECURITY-LOG.md` conflict often; keep both sides, newest first.

GitHub Actions minutes are used up, so CI does not run today. The maintainers run the Docker suites by hand
([../manual-test-procedure.md](../manual-test-procedure.md)). Say in your PR which checks you ran.

## 8. How it is secure

* Dependencies are pinned and hash-checked (`go.sum`, `Cargo.lock`, `package-lock.json`, hash-locked `requirements`, CMake
  SHA-256 tarballs). Do not "fix" a failed hash by disabling the check (CWE-494, SLSA).
* Never commit `.env`, keys or tokens (`.gitignore` blocks `.env`, `*.key`, `*.pem`); `deploy/generate_env.py` writes
  random development secrets to a git-ignored `deploy/.env` with mode 0600.
* Never disable TLS verification to make a build work. A private CA is supported (`--ca-file`, `NODE_EXTRA_CA_CERTS`).
* C++ builds with `-Wall -Wextra -Werror`, stack protector, `_FORTIFY_SOURCE=3`, PIE and RELRO (CLAUDE.md section 3).

## 9. Limitations

No CI at the moment; no Windows OpenSSL for the C++ node; NodeBridge and the Python, Rust and TypeScript gateways were removed (ADR-031).

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `go test -race`: "cgo" / "C compiler" | no C toolchain | install gcc (Windows: MinGW/WinLibs) or drop `-race` locally |
| Go gateway: `startup error: attachment store` | default folders are the container paths `/data/...` | set `GATEWAY_ATTACHMENT_DIR` and `GATEWAY_WORKSPACE_DIR` to writable folders |
| Gateway refuses to start | `GATEWAY_ADMIN_KEY` missing or under 16 characters | export a 16+ character value (dev only) |
| Web: `node:sqlite` not found | Node older than 22 | install Node 22+ |
| CMake: dependency download fails / hash mismatch | blocked GitHub or a changed file | section 5; never edit the pinned hash to make it pass |
| `python` not found on Linux | the command is `python3` | use `python3` or a venv |
| `docker compose` unknown | Compose v1 | install Compose v2 (2.17+) |
| CRLF noise in a diff of `CMakeLists.txt` | the file has mixed line endings | edit byte-preserving; check `git diff --stat` before pushing |
| Windows paths or `.cmd` files behave oddly | shell quoting | use PowerShell for `.ps1`, WSL/Git Bash for `.sh` |
