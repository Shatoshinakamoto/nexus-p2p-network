# `P2P-AI-Desktop/core/setup-bundle.list`

**What it is.** The list of files the desktop app carries inside its binary and writes to its data folder ([features/bundled-setup.md](../features/bundled-setup.md)). Read by `P2P-AI-Desktop/core/build.rs` at build time, which embeds exactly these files. Added 2026-11-23 at the maintainer's request (thread "Bundle compose files into the volunteer app").

**Format.** Two header comment lines, then one line per file: `<mode> <path>`. `mode` is `755` (executable in git) or `644`; `path` is relative to the repository root, forward slashes.

```
755 deploy/volunteer/setup.sh
644 deploy/volunteer/compose.yml
644 P2P-AI-Nodes/Go/go.mod
```

**Generated, never hand-edited.** `python3 -I scripts/setup_bundle.py update` writes it from `git ls-files`; `check` fails when it is stale ([commands/setup-bundle.md](../commands/setup-bundle.md)). The local CI's `desktop` check runs `check`.

**What is on it, and why** (the `INCLUDE` list in `scripts/setup_bundle.py`; all added 2026-11-23 by the bundled-setup thread for the maintainer's request):

| Entry | Why |
|---|---|
| `.dockerignore` | the build context rules (keeps `.env`, keys and `gateway-settings.env` out of images) |
| `deploy/volunteer/` (all tracked files) | Compose files, `setup.sh`, `setup.ps1`, `options.json`, `images.lock`, probes, Windows VM files |
| `deploy/Dockerfile.{node.go,gateway.go,egress,web,ollama-guard,compose-broker,ingress,windows-vm,sandbox,sandbox.*}` | every image the volunteer Compose files and setup.sh build |
| `deploy/apt-install-pinned.sh`, `ollama_guard.py`, `probe-platform.sh`, `node-native-entrypoint.sh`, `deploy/ingress/`, `deploy/requirements/`, `deploy/lab/` (offline lab toolbox: semgrep rules, Go tools module, notice; added 2026-12-12), `deploy/desktop-commander/`, `deploy/toolkits/` | files those Dockerfiles copy |
| `P2P-AI-Nodes/Go/`, `P2P-AI-Gateways/Go/` | the only node and gateway (ADR-031, ADR-034) |
| `P2P-AI-Web/TypeScript/` | the optional website overlay (`compose.website.yml`) |

**Left out on purpose:** `deploy/volunteer/compose.mock-ollama.yml` (test-only; its image needs the deprecated Python node), every untracked file, and anything matching the secret deny list.

**Changing it.** Edit `INCLUDE`/`EXCLUDE` in `scripts/setup_bundle.py`, run `update`, and say in the pull request why the file must ship. A maintainer approves additions. Risk of misconfiguring: an over-broad entry ships more code than needed (bigger app, more to keep patched); a secret-shaped file is refused at two places, but never add key material to the repository.
