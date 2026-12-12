# P2P-AI — Documentation Index

Project names: **P2P-AI-Nodes** (was Project A), **P2P-AI-Gateways** (was Project B), **P2P-AI-Web** (`P2P-AI-Web/TypeScript/`, was `p2p-ai-model-network/web/`).

## Start here

| Document | Description |
|---|---|
| [user-guide.md](user-guide.md) | **The user guide, a screenshot tour**: every page of the desktop app (Node and Gateway views) and the website, with what it shows and how to use it |
| [commands/docs-screenshots.md](commands/docs-screenshots.md) | The two scripts that retake the screenshots in `docs/images/` |
| [../tutorial.md](../tutorial.md) | **The setup and usage tutorial**: what P2P-AI is, a one-machine run, lending a computer, a gateway without Docker, the chat website, the API, the decentralized gateway, signed releases, developer setup and developer tutorials |
| [../dockers.md](../dockers.md) | **Every Docker setup**: peer node, peer gateway, everything bundle, both dev stacks, GPUs and the host Ollama, sandboxes, web tools, test layouts, what each container can reach |
| [api/README.md](api/README.md) | **Developer API reference**: every HTTP route of every service, with auth and a plain description, kept complete by `scripts/check_api_docs.py` |
| [../DOCUMENTATION.md](../DOCUMENTATION.md) | All the documentation in one generated file, in parts with a table of contents ([how it is built](commands/build-docs-bundle.md)) |
| [glossary.md](glossary.md) | Plain-English terms |
| [HANDOFF.md](HANDOFF.md) | **Session handoff**: in-flight work, the ordered "Open next" list and copy-paste prompts so a new agent session (P2P-AI or P2P-AI-Private) picks up immediately |

## Developer API reference

| Document | Description |
|---|---|
| [api/README.md](api/README.md) | Index of every service and its address, shared conventions (credentials, errors, request ids, streaming, limits), quick-start calls |
| [api/gateway.md](api/gateway.md) | The Go gateway's main API: health, models and inference, jobs, files, workspaces, projects, agent runs, toolkits, experimental features, discovery, administration; and the other gateway languages |
| [api/node-port.md](api/node-port.md) | The node attachment protocol and the federation member protocol |
| [api/web.md](api/web.md) | The web app's routes: sign-in and MFA, chat and models, conversations and projects, the legacy peer registry, administration and health |
| [api/decentralized.md](api/decentralized.md) | The decentralized gateway's added routes (projects, accounts, operator, federation) and the discovery directory |
| [api/node-local.md](api/node-local.md) | Services on a volunteer's machine: node status port, Node Manager, sandbox runner, web runner, egress proxy, the node's Ollama calls, the Ollama guard, ingress, mock Ollama |
| [commands/check-api-docs.md](commands/check-api-docs.md) | `scripts/check_api_docs.py`: fails when a route in the source is missing from `docs/api/` |

## Universal docs (apply to every language)

| Document | Description |
|---|---|
| [universal-architecture.md](universal-architecture.md) | 3-tier ladder + apex + 4th distributed-model cluster, planes |
| [glossary.md](glossary.md) | Plain-English terms |
| [protocol-and-api.md](protocol-and-api.md) | Ollama/OpenAI/tool-call APIs, auth, rate limits, metering, control/data plane |
| [security-model.md](security-model.md) | Threats, controls, known vulnerabilities |
| [security/audit-2026-12-05.md](security/audit-2026-12-05.md) | Security and source audit of 2026-12-05: scanners run, findings AUD-P2P-01..11, open checklist |
| [features/release-process.md](features/release-process.md) | Manual test gates and the signed release procedure (while GitHub Actions minutes are used up) |
| [features/desktop-installers.md](features/desktop-installers.md) | Windows and Linux installers for the desktop app and the IDE, cosign-signed, uploaded as draft GitHub releases from the PC |
| [commands/release-app.md](commands/release-app.md) | `scripts/release_app.py`: build, sign, verify and upload the app installers |
| [commands/release-pc.md](commands/release-pc.md) | `scripts/release-pc.ps1`: run one release stage on the Windows PC with secrets read privately |
| [commands/third-party-notices.md](commands/third-party-notices.md) | `scripts/third_party_notices.py`: licence gate and `THIRD-PARTY-NOTICES.txt` for a Tauri app |
| [files/licence-review.md](files/licence-review.md) | Licence review of what ships: the installer allow-list, results per app and image, open items |
| [features/desktop-config-gateway-sandbox.md](features/desktop-config-gateway-sandbox.md) | Desktop app setup plan (ADR-037, 2026-11-30): public STUN by default, master gateway opt in (P1 built); container engine and "Windows jobs run in" pickers with the Codex runner panel (P2 built); gateway and tool-node sandboxes, auto-join, native Windows mode (planned) |
| [features/codex-windows-sandbox.md](features/codex-windows-sandbox.md) | OpenAI Codex's Windows sandbox as an opt-in Windows backend (ADR-036): the helper `p2p-winbox-codex.exe`, `codex-elevated` and `codex-restricted`, how it works with the universal sandbox's Windows copies (added 2026-11-30) |
| [commands/p2p-winbox-codex.md](commands/p2p-winbox-codex.md) | `p2p-winbox-codex.exe`: every option, the JSON request and result, exit codes, updating the Codex tag |
| [commands/codex-windows-e2e.md](commands/codex-windows-e2e.md) | `scripts/codex_windows_e2e.py`: native Windows end-to-end check of the Codex sandbox backend (gateway, runner, node with `sandbox_addr`) |
| [features/container-engines.md](features/container-engines.md) | Docker or Podman: one setting (`P2P_CONTAINER_ENGINE`, `setup.sh --engine`) for setup, `p2p.py` and the release scripts; Podman differences and the rootless-only network rule |
| [features/local-ci.md](features/local-ci.md) | Automatic checks without GitHub Actions: `scripts/local_ci.py` runs the old CI checks on the owner's PC and posts commit statuses to PRs in all three repos |
| [release-variants.md](release-variants.md) | What ships and which choices are variants or opt-ins: node languages, sandbox OS (single and multi), Ollama and toolkit presets, gateway languages, web, presets, executables |
| [features/gateway-presets.md](features/gateway-presets.md) | Opt-in env presets for the peer gateway (exec, workspace, context pool, agents, all-dev) and the language gateway images |
| [restructure/README.md](restructure/README.md) | **Next goal**: restructure around one volunteer Docker setup (host Ollama first) and one universal Rust + TypeScript desktop app; steps and the 2026-11-15 decisions (ADR-025) |
| [features/tandemforge-interop.md](features/tandemforge-interop.md) | Design (ADR-028): TandemForge joins P2P-AI gateways as a node; runners by isolation level (`container`, `host-os`, `policy-only`), gateway switches, phases |
| [restructure/NEXUS-NODES-RESTRUCTURE.md](restructure/NEXUS-NODES-RESTRUCTURE.md) | Plan and status (2026-12-05): restructure the network for NEXUS nodes: engine lanes, heavy/light routing, routing modes, auto clusters, tool-only sync, light desktop node, Private split (NR-1..NR-14) |
| [restructure/docker-consolidation.md](restructure/docker-consolidation.md) | Plan: fold the release Docker setups into `deploy/volunteer`, host Ollama first, node and gateway roles, image budgets |
| [run-without-the-app.md](run-without-the-app.md) | Every volunteer setup choice with its hint, flag, default and what it opens (generated from `deploy/volunteer/options.json`) |
| [files/volunteer-options.md](files/volunteer-options.md) | `deploy/volunteer/options.json`: the one list of setup choices the desktop app shows; format, every entry and how to add one |
| [commands/volunteer-options.md](commands/volunteer-options.md) | `scripts/volunteer_options.py check` and `render`: keep the options list in step with `setup.sh` and generate the reference page |
| [features/branding.md](features/branding.md) | One logo for every app: the brain logo with a badge per app (desktop, IDE, website, node, tray with status light) and how the icons are built |
| [commands/make-icons.md](commands/make-icons.md) | `branding/make_icons.py` (builds every app icon from the logo; `--check` finds stale icons) and `branding/verify_icons.py` |
| [files/branding-assets.md](files/branding-assets.md) | The logo and every icon file built from it: format, where it is used, why it is there |
| [files/account-service-data.md](files/account-service-data.md) | `ACCOUNTS_DATA_DIR`: the account service's state file and keys, format, permissions, backup and restore |
| [features/bundled-setup.md](features/bundled-setup.md) | The desktop app carries its setup files and writes them to `%APPDATA%\P2P-AI` or `~/.p2p-ai` (or a chosen folder); all-in-one defaults, Windows VM when possible with "turn on virtualization" help, pull else build (added 2026-11-23) |
| [features/desktop-ollama-install.md](features/desktop-ollama-install.md) | **Install Ollama from the desktop app**: Ollama's own pinned installers (Windows `install.ps1`, Linux `install.sh`), SHA-256 checked before execution, fixed-program run, macOS download link, and how to change the version (added 2026-12-04) |
| [files/ollama-installer-lock.md](files/ollama-installer-lock.md) | `core/src/ollama.rs` `LOCK`: both Ollama installer pins (version, file, SHA-256, release URL), where each hash came from, and how to change an entry (added 2026-12-04) |
| [files/setup-bundle-list.md](files/setup-bundle-list.md) | `P2P-AI-Desktop/core/setup-bundle.list`: the files the app embeds, why each is there |
| [files/images-lock.md](files/images-lock.md) | `deploy/volunteer/images.lock`: digest-pinned images setup pulls instead of building |
| [commands/setup-bundle.md](commands/setup-bundle.md) | `scripts/setup_bundle.py update` and `check`: keep the embedded file list current |
| [features/desktop-app.md](features/desktop-app.md) | The desktop app's Node view (phase 1): one window to set up, start and watch the volunteer Docker setup; Gateway, Node and Connectivity pages (NAT check, relays, punch state) |
| [commands/desktop-app.md](commands/desktop-app.md) | npm scripts of the desktop app |
| [configuration/desktop-app.md](configuration/desktop-app.md) | The desktop app's Tauri settings and capability, key by key |
| [features/desktop-app-core.md](features/desktop-app-core.md) | The desktop app's Rust core: reads the options list, checks every choice and builds the setup argument list |
| [restructure/desktop-app.md](restructure/desktop-app.md) | Plan: the desktop app's Node and Gateway views, Docker control limited to our containers, keys, TLS certificates and join files, security controls |
| [restructure/agentic-ide-plan.md](restructure/agentic-ide-plan.md) | Plan (2026-11-17, ADR-029): an end-user agentic IDE (Tauri + React + Monaco with VS Code extension support, own repo), local/public/manual gateways, chat and Autopilot/Auto Improve switches, phases I0-I7, universal accounts sketch |
| [restructure/desktop-visibility-and-redesign.md](restructure/desktop-visibility-and-redesign.md) | Plan (decided 2026-11-16, ADR-027): everything volunteers and operators should see in the desktop app, mapped to existing data and gaps, and the React + TypeScript redesign in phases |
| [features/volunteer-all-in-one.md](features/volunteer-all-in-one.md) | The all-in-one volunteer stack (`deploy/volunteer`, experimental): node, optional own gateway with local TLS, Ollama for the host's GPU or the host's Ollama, Linux sandbox, web tools, and isolation proven at every start; two releases (standard, and with a Windows 11 VM that needs KVM) |
| [features/volunteer-windows-vm.md](features/volunteer-windows-vm.md) | The "with Windows" release's VM (`setup.sh --windows`, experimental): dockur/windows with KVM, a KVM check that stops setup with a clear message, a one-time install through a Microsoft-only proxy, then a VM with no way out and a password on its console; the Windows runner in it, and a second node that reaches it through a socket bridge, never on the VM's network |
| [files/desktop-commander-pin.md](files/desktop-commander-pin.md) | `deploy/desktop-commander/`: the pinned Desktop Commander npm tree, its security overrides and the tool-list digest |
| [files/universal-tools-pin.md](files/universal-tools-pin.md) | `deploy/universal-tools/`: the pinned language servers (pyright, typescript, typescript-language-server) of the universal sandbox image |
| [files/windows-toolkits-lock.md](files/windows-toolkits-lock.md) | `deploy/volunteer/windows/toolkits.lock`: the Windows VM's optional toolkits (Git, Python, Node.js, PowerShell 7), every pinned version and hash, where each hash comes from, how to change one |
| [files/windows-vm-oem.md](files/windows-vm-oem.md) | `deploy/volunteer/windows/`: the VM image's entry wrapper (every allowed, refused and forced dockur setting) and first-logon script (every step), why and how to change them |
| [features/everything-bundle.md](features/everything-bundle.md) | The single-host "everything" bundle: gateway, node, Ollama, web and ingress with a locally generated HTTPS certificate (`ingress gencert`, `deploy/everything`) |
| [features/release-products.md](features/release-products.md) | The peer-node and peer-gateway release archives: product files from the release commit, images pinned by digest, signed with the release (platform roadmap phase 6) |
| [features/compression.md](features/compression.md) | Compression design, and the gzip the gateways do today |
| [features/file-attachments-and-agentic-workspaces.md](features/file-attachments-and-agentic-workspaces.md) | Attachment lifecycle, workspace API, and agentic file I/O design |
| [features/files-workspaces-agents-mcp-design.md](features/files-workspaces-agents-mcp-design.md) | Design record and delivery order for uploads, artifacts, workspaces, agent runs and the MCP host |
| [features/artifacts-and-exports.md](features/artifacts-and-exports.md) | Go gateway: artifact registry, job outputs, ZIP exports with a checksum manifest, export expiry |
| [features/job-artifacts.md](features/job-artifacts.md) | Slice D: any job registers all its outputs as artifacts (SHA-256, caps, ACL) and embeds them in the job record |
| [features/backup-encryption.md](features/backup-encryption.md) | `p2p-backupcrypt`: opt-in AES-256-GCM sealing of `backup.py` backups |
| [runbooks/backup-restore.md](runbooks/backup-restore.md) | Backup, encrypt, restore and verify runbook, scripted test |
| [features/projects-and-workspaces.md](features/projects-and-workspaces.md) | Go gateway: projects with roles, versioned workspaces, snapshots, restore, project exports, sessions |
| [features/project-drafts.md](features/project-drafts.md) | Go gateway: project draft lines (ADR-035 U1a): start a draft from main, commit to it, promote it as the next version or delete it; flow-file changes need the owner |
| [features/retention-and-data-deletion.md](features/retention-and-data-deletion.md) | Go gateway: file and job-output retention, an operator view and purge of a key's data, orphaned projects, project ownership transfer |
| [features/node-workspace-tools.md](features/node-workspace-tools.md) | Go node: the `fs-workspace` MCP toolkit (list, stat, read, search, write, mkdir, move, delete) run in a supervised, permission-limited Node.js process and called with the signed `workspace_tool` command; `mcp_host` config. Go gateway: `/v1/projects/{id}/workspace/tools` routes (viewers read, editors write) and `GATEWAY_WORKSPACE_TOOLS` |
| [features/client-sdk-go.md](features/client-sdk-go.md) | Go client library `p2pai` (standard library only): chat (whole and streamed), models, embeddings, usage, jobs, files, projects and sandbox runs; https except loopback, verified TLS 1.2+, no redirects, bounded answers, errors without the key |
| [features/client-sdk-typescript.md](features/client-sdk-typescript.md) | TypeScript client library `p2pai-client` for Node.js (no runtime dependencies): the Go library's coverage and rules; streams as async iterators |
| [features/client-sdk-python.md](features/client-sdk-python.md) | Python client library `p2pai` (standard library only): the Go library's coverage and rules; streams as iterators |
| [features/agent-runs.md](features/agent-runs.md) | Go gateway: durable agent runs (`/v1/agents/runs`) where a model works on a project for several steps with the workspace tools; tool policy, approvals of write calls by the run's key, per-step access checks, limits, an event log with SSE replay, cancellation, deadlines, restart handling; `GATEWAY_AGENT_RUNS` |
| [features/task-board.md](features/task-board.md) | Task board toolkit: `task_list`, `task_add`, `task_update` per project, editor role and approval for changes |
| [features/toolkit-orchestration.md](features/toolkit-orchestration.md) | Experimental toolkit helpers: `environments` (OS environments for models), `context_symbols`, tool-call statistics for dashboards, registry `os` tag, planned OS toolkits |
| [commands/load-test.md](commands/load-test.md) | `scripts/load_test.py` and `scripts/load-soak.sh`: concurrent load and soak tests against the two-node test stack, with resource sampling and pass thresholds |
| [configuration/compose-load.md](configuration/compose-load.md) | `deploy/compose.load.yml`: the load-test overlay (loopback port, test-only raised limits) |
| [commands/site-image-smoke.md](commands/site-image-smoke.md) | `scripts/site-image-smoke.sh`: hardened smoke test of the Federation Hub site image |
| [commands/sast-gate.md](commands/sast-gate.md) | `scripts/sast_gate.py`: the SAST gate of the CI job `sast` (Bandit, gosec, Semgrep); new high-severity findings fail unless the reviewed baseline accepts them |
| [files/directory-image.md](files/directory-image.md) | `deploy/Dockerfile.directory`: the discovery directory image, its settings and an example Compose service |
| [commands/container-engine-sh.md](commands/container-engine-sh.md) | `scripts/container-engine.sh`: sourced helper that runs the shell test scripts on Docker or Podman (`P2P_CONTAINER_ENGINE`) |
| [commands/directory-image-smoke.md](commands/directory-image-smoke.md) | `scripts/directory-image-smoke.sh`: hardened smoke test of the directory image |
| [files/site-image.md](files/site-image.md) | `deploy/Dockerfile.site`: the Federation Hub site image, its defaults, the settings a Compose service sets, and an example service |
| [files/sast-baseline.md](files/sast-baseline.md) | `.sast-baseline.json`: every reviewed and accepted high-severity SAST finding, with its reason |
| [commands/setup-ps1-pc-check.md](commands/setup-ps1-pc-check.md) | `scripts/setup-ps1-pc-check.sh`: the Windows `setup.ps1` check against a TLS gateway on the same PC (PowerShell 5.1 and 7, single node and three OSes) |
| [commands/busy-heartbeat-e2e.md](commands/busy-heartbeat-e2e.md) | `scripts/busy_heartbeat_e2e.py`: native end-to-end check that two nodes stay routed and every request succeeds while they run slow model jobs (real Go gateway, real Ollama or the busy-model mock) |
| [commands/pull-heartbeat-e2e.md](commands/pull-heartbeat-e2e.md) | `scripts/pull_heartbeat_e2e.py`: native end-to-end check that a node stays online at the gateway while it downloads a model (real Go gateway, any of the five nodes, slow mock pull) |
| [commands/tier-routing-e2e.md](commands/tier-routing-e2e.md) | `scripts/tier_routing_e2e.py`: live tier routing check (climb, tiered notes and apex synthesis, distributed cluster) with three Go nodes on the node port, an HTTP distributed node and a real Ollama |
| [commands/remote-gateway-e2e.md](commands/remote-gateway-e2e.md) | `scripts/remote_gateway_e2e.py`: the all-in-one stack in remote mode against a throw-away gateway on this host's LAN address (setup refusals, probes, attach and approval through the gateway relay, relay log, CONNECT probe); Linux and Windows |
| [commands/punch-nat-e2e.md](commands/punch-nat-e2e.md) | `scripts/punch_nat_e2e.py`: hole punching through two NATs in containers (ADR-026 phase 2): a direct QUIC path with cone NATs, a clean relay fallback with a symmetric NAT, and (phase 3b) a punch with no relay through a Go rendezvous or the directory |
| [commands/admin-replicas-e2e.md](commands/admin-replicas-e2e.md) | `scripts/admin_replicas_e2e.py` and `scripts/admin_phone_check.mjs`: two Go gateways on a real Redis (shared audit, usage history, job list, outage fallback), the admin allow-list on the Go and Rust binaries, and the admin page at 390 px in a real browser |
| [commands/client-sdk-e2e.md](commands/client-sdk-e2e.md) | `scripts/client_sdk_e2e.py`: the `p2pai` CLI (or, with `--client typescript` or `--client python`, that library) against a real Go gateway and node over TLS with a CA made per run; every call and the failure paths |
| [commands/embed-e2e.md](commands/embed-e2e.md) | `scripts/embed_e2e.py`: real Go gateway, a real node and the mock Ollama; embeddings through an attached node that lists `embed_v1`, on all three embeddings routes |
| [commands/redis-modes-e2e.md](commands/redis-modes-e2e.md) | `scripts/redis_modes_e2e.sh`: the Go gateway's shared replica state on real local Redis servers in single, Sentinel (with a forced failover) and Cluster mode |
| [commands/selftrain-e2e.md](commands/selftrain-e2e.md) | `scripts/selftrain_e2e.py`: native end-to-end check of idle evaluation jobs (real Go gateway, a real node in any of the five languages, mock Ollama, no Docker) |
| [commands/toolcall-scorecard.md](commands/toolcall-scorecard.md) | `scripts/toolcall_scorecard.py`: scores how well an Ollama model calls the project's tools (30 fixed tasks: select, args, chain, decline), with a `--min-score` gate |
| [files/toolcall-tasks.md](files/toolcall-tasks.md) | `deploy/toolcall-tasks.json`: the scorecard's fixed tasks and tool copies, format and how to change them |
| [features/node-net-compose-desktop-design.md](features/node-net-compose-desktop-design.md) | Design (2026-11-11): internet tools on volunteer nodes kept off the LAN (`net` toolkit, egress proxy), Docker compose testing behind an allow-list sanitizer (`compose-lab`), and Desktop Commander style sessions and bundles per operating system |
| [features/compose-broker.md](features/compose-broker.md) | Compose broker (experimental, off by default): `p2pcompose` runs a gateway-signed `compose_up_test` on the volunteer's own Docker engine, on internal networks without a host address, with tmpfs volumes and limits, one check, bounded logs and full clean-up; the only holder of the engine socket, with no network |
| [features/compose-lab.md](features/compose-lab.md) | `compose-lab` toolkit 0.1.0: `compose_check` lists what a volunteer's node would refuse in a Docker compose file (host mounts, the Docker socket, published ports, host networking, privileges) and returns a safe version; read only |
| [features/code-nav.md](features/code-nav.md) | `code-nav` toolkit 0.1.0: `find_definition` tells a model which file and line define a function, class, type or variable, from the current files, so small models edit the right file; read only |
| [features/offline-docs.md](features/offline-docs.md) | `offline-docs` toolkit 0.1.0: `lookup_docs` gives the signature and help text of a Python or Go name from the sandbox image, without the internet; read only, never runs project code |
| [files/compose-allowlist.md](files/compose-allowlist.md) | The compose allow-list: every setting a test stack may use, why, who asked, and how to change it |
| [features/egress-proxy.md](features/egress-proxy.md) | Egress proxy `p2pegress` 0.1.0 (experimental): the only way out for a node's internet tools; public addresses on ports 80 and 443 only, never the volunteer's LAN, host, containers or metadata addresses; `docs` and `open` modes, limits, log; mode `gateway` (the remote gateway relay) and mode `socket` (the bridge from the Windows node to the runner in the VM) |
| [commands/p2pegress.md](commands/p2pegress.md) | `p2pegress` and `p2pegress-probe`: every flag, variable, exit code and the check that runs from the internal network |
| [commands/p2preach.md](commands/p2preach.md) | `p2preach` 0.4.0, the connectivity agent of ADR-026: `natcheck`, `stun-serve`, the relay path (`relay`, `serve` for a gateway behind NAT, `dial` for nodes), hole punching the `rendezvous` command and the P2P-AI-Stuns `stuns` / `stuns-register` commands; every flag, exit codes, privacy |
| [features/p2p-ai-stuns.md](features/p2p-ai-stuns.md) | P2P-AI-Stuns (ADR-032 phase 4): the project's public STUN servers that register with the master; image, Compose folder, security, troubleshooting |
| [configuration/stuns-compose.md](configuration/stuns-compose.md) | `deploy/stuns/compose.yml` and `.env`: one P2P-AI-Stuns server, every key and its security effect |
| [configuration/compose-reach-test.md](configuration/compose-reach-test.md) | `deploy/compose.reach-test.yml` (TEST ONLY): the relay path in containers with throwaway keys; every key |
| [configuration/compose-punch-test.md](configuration/compose-punch-test.md) | `deploy/compose.punch-test.yml` and `deploy/Dockerfile.punch-test` (TEST ONLY): two NAT routers, a relay and two agents for the hole-punching test; every service and key |
| [configuration/compose-punch-python.md](configuration/compose-punch-python.md) | TEST ONLY overlay: the Python node's own dialer as agent-b in the two-NAT punch test (ADR-026 phase 2b) |
| [configuration/compose-punch-portmap.md](configuration/compose-punch-portmap.md) | `deploy/compose.punch-portmap.yml` (TEST ONLY): overlay with a PCP/NAT-PMP router (miniupnpd) on side A and a symmetric NAT on side B (ADR-026 phase 4); every key |
| [configuration/compose-punch-ipv6.md](configuration/compose-punch-ipv6.md) | `deploy/compose.punch-ipv6.yml` (TEST ONLY): dual-stack overlay with stateful IPv6 firewalls and no NAT, proving the IPv6 direct path (ADR-026 rank 8); every key |
| [configuration/compose-punch-portmap-tcp.md](configuration/compose-punch-portmap-tcp.md) | `deploy/compose.punch-portmap-tcp.yml` (TEST ONLY): overlay that drops all UDP at NAT B and runs the gateway agent with `--punch-tcp`, proving the TLS-over-TCP direct path (ADR-026 phase 4b); every key |
| [configuration/compose-punch-rendezvous.md](configuration/compose-punch-rendezvous.md) | `deploy/compose.punch-rendezvous.yml` (TEST ONLY): overlay that removes the relay from the hole-punching test, with a Go rendezvous, the directory as rendezvous and a STUN server (ADR-026 phase 3b); every key |
| [configuration/compose-egress.md](configuration/compose-egress.md) | `deploy/compose.egress.yml`: the proxy, the web runner (profile `web`), their checks, the two networks and the volumes; every key |
| [files/egress-docs-allowlist.md](files/egress-docs-allowlist.md) | The built-in host list of the proxy's `docs` mode: every host, why, and how to change it |
| [features/web-search.md](features/web-search.md) | Web search and documentation lookup (experimental, off by default): `web_search` and `docs_lookup` (e.g. Context7) as a `web_fetch` of the operator's URL template (`GATEWAY_NET_SEARCH_URL`, `GATEWAY_NET_DOCS_URL`) |
| [features/web-fetch.md](features/web-fetch.md) | Web fetch (experimental, off by default): the Go gateway's `web_fetch` tool (toolkit `web`, `GATEWAY_NET_TOOLS`), the approval of new hosts in agent runs and the stop of Auto-approve after web content; the web runner `p2pweb` 0.1.0 fetches one public page through the egress proxy and the Go node forwards gateway-signed commands to it |
| [features/web-browse.md](features/web-browse.md) | Web browse (experimental, off by default): the Go gateway's `web_browse` tool (toolkit `web` 0.2.0) opens one public page in a volunteer node's headless browser (Playwright MCP and Chromium, the web runner's browser image, `setup.sh --browser`), runs up to 8 allow-listed steps and returns an accessibility snapshot; typed text waits for the run owner |
| [commands/p2pcompose.md](commands/p2pcompose.md) | `p2pcompose`: every flag, variable, exit code, the info record and the socket API of the compose broker |
| [commands/p2pweb.md](commands/p2pweb.md) | `p2pweb` and `p2pweb-probe`: every flag, variable, exit code, the socket API and the 26 checks |
| [features/edit-toolkit.md](features/edit-toolkit.md) | `edit` toolkit 0.3.1: `replace_in_file`, `apply_patch` (a unified diff over several files, whole or not at all, with a dry run) the lint gate (checker findings in the edit's own answer, `GATEWAY_EDIT_LINT`) and the write guard for `write_file` in agent runs (literal backslash-n line breaks fixed before approval, Python and Go text that cannot parse refused, `GATEWAY_AGENT_WRITE_GUARD`) |
| [features/quality-toolkit.md](features/quality-toolkit.md) | `quality` toolkit: `diagnostics` checks source files without running them (python, json, javascript, shell, c, cpp, go) and `format_check` lists the lines gofmt, rustfmt, clang-format or a whitespace check would change; findings as file, line, column, message |
| [features/git-commit-tool.md](features/git-commit-tool.md) | `git_commit` (checkpoint and patch built; local commit designed) saves an agent's work as a named checkpoint, a patch, or a commit in the person's own repository through the IDE or desktop app |
| [features/workspace-snapshots.md](features/workspace-snapshots.md) | Workspace snapshots (`fs-workspace` 1.3.0): `workspace_snapshot`, `workspace_restore`, `workspace_snapshots`, `workspace_snapshot_drop` save the whole node copy and put it back; `workspace_diff` (1.4.0) shows what changed since a snapshot as unified diffs; store beside the copy, verified before a restore, limits, access, troubleshooting |
| [features/tool-capability-plan.md](features/tool-capability-plan.md) | Proposal (nothing built): which public MCP servers to adopt, rebuild or avoid, an adapter for third-party servers, and ranked ways to make small Ollama models call tools reliably |
| [features/docker-gpu-backend.md](features/docker-gpu-backend.md) | Opt-in `docker-p2p --backend gpu`: Compose GPU reservation for Ollama with bounded jobs and a display warning |
| [features/gpu-speedups.md](features/gpu-speedups.md) | GPU speed-ups: settings bench on the RX 7900 XT (flash attention, q8_0 KV, tasks at once), a quick eval round on the GPU (5.4x faster than CPU), a labeled MoE test and draft hardware profiles including unified-memory (Strix Halo class) |
| [features/embedding-retrieval.md](features/embedding-retrieval.md) | Embedding retrieval for Autopilot and large codebases: `P2P_EMBED_MODEL` and `SMOKE_POOL_BUILD`, how hits reach work runs, the pool limits that block 100 to 500 MB repos today |
| [features/cpu-speedups.md](features/cpu-speedups.md) | CPU speed-ups for Autopilot eval rounds: where round 8 spent its time, PC benchmark of Ollama settings (decode is RAM-bound), ranked plan with estimates |
| [features/autopilot-and-auto-improve.md](features/autopilot-and-auto-improve.md) | Design (ADR-022, nothing built): experimental Autopilot and Auto Improve missions, tool orchestrator, caps, toggles and dashboards |
| [features/network-self-training.md](features/network-self-training.md) | Proposal (ADR-023; built 2026-11-11: S1 Go gateway experience store `GATEWAY_EXPERIENCE`, S2a Go node idle detection and `self_training` config, S2c idle evaluation jobs `GATEWAY_SELF_TRAINING` between the Go node and the Go gateway, S2b the same node side in the Python, TypeScript, Rust and C++ nodes with shared test cases, S3 sharing experience records between Go gateways through a federation hub with `GATEWAY_EXPERIENCE_SHARE`, `GATEWAY_EXPERIENCE_ACCEPT_TRUST` and `GATEWAY_FEDERATION_HUB_EXPERIENCE`): opt-in idle-time self-training for the decentralized network: signed experience records (strategies, OS and language facts, routing outcomes) shared without weight training, idle detection and idle evaluation jobs on nodes, local LoRA/QLoRA adapters behind an evaluation gate (needs go-ahead), why cross-operator weight exchange is not proposed; method survey |
| [features/context-pool.md](features/context-pool.md) | Per-project context pool: BM25 search, outline and chunk tools over a project's text files, builds, limits, deletion with the project (ADR-020) |
| [features/text-extraction-and-search.md](features/text-extraction-and-search.md) | Go node `fs-workspace` 1.1.0: `find_files`, `file_info`, `extract_text` (text, HTML, docx, xlsx, pptx, OpenDocument) and documents in `search_text`; bounded ZIP and XML parsing, formats, limits, errors |
| [features/remote-mcp-endpoint.md](features/remote-mcp-endpoint.md) | Go gateway: remote MCP endpoint (`/v1/projects/{id}/mcp`, Streamable HTTP) for MCP clients such as Hermes: a project's workspace tools in sessions bound to one key, project and access value; Hermes configuration, limits, errors; `GATEWAY_MCP_ENDPOINT` |
| [features/node-workspace-sync.md](features/node-workspace-sync.md) | Go gateway and Go node: copy a project's workspace version to an attached node with signed commands, fetch grants and digest checks, delete copies the gateway no longer lists, and bring the node's changes back as a new version with version checks; policy gate on node workspace commands |
| [features/settings-shares-relay.md](features/settings-shares-relay.md) | Go gateway: opt-in relay for NEXUS settings share codes (end-to-end encrypted, expiry, use limit, revoke; `GATEWAY_SETTINGS_SHARES`) |
| [features/tool-shares.md](features/tool-shares.md) | Go gateway: N6 tool shares, a member lends picked local tools to a project's agent runs (`peer` tools, `GATEWAY_TOOL_SHARES`) |
| [features/embodied-commons.md](features/embodied-commons.md) | Go gateway: embodied skill and atlas commons (EMB-40..42): signed NEXUS packs, replay votes, app-update warnings (`GATEWAY_EMBODIED_COMMONS`) |
| [commands/p2phands.md](commands/p2phands.md) | `p2phands`: remote-hands keys, provider (dry or exec executor) and requester from a terminal (EMB-43, ENW-6) |
| [features/embodied-hands.md](features/embodied-hands.md) | Go gateway + provider helper: remote hands relay, body directory, lease heartbeats and dead-man stop (EMB-43, ENW-2, ENW-6; `GATEWAY_EMBODIED_HANDS`) |
| [features/embodied-trust.md](features/embodied-trust.md) | Remote-hands trust: receipt-backed reputation, independent signed witnesses, physical rehearsal (ENW-13, ENW-5, ENW-15) |
| [features/embodied-body.md](features/embodied-body.md) | One owner, one body: signed body cert and event signals between a person's own nodes (ENW-9) |
| [research/enw10-small-model-study.md](research/enw10-small-model-study.md) | ENW-10 measurement: small local models with and without commons skills; replay plus model-on-drift wins (88 % vs 58 % at 3B) |
| [features/embodied-remote-hands-scope.md](features/embodied-remote-hands-scope.md) | Go library `embodiedscope`: deny-by-default remote-hands scopes, owner offers, leases, no irreversible intents, master revocation list (EMB-43/47) |
| [features/receipt-log-verifier.md](features/receipt-log-verifier.md) | Go library `receiptlog`: verifies the Private master's receipt transparency log (signed tree heads, RFC 9162 proofs; EMB-46) |
| [roadmap/EMBODIED-NETWORK-PLAN.md](roadmap/EMBODIED-NETWORK-PLAN.md) | Plan: embodied-capable decentralised network (EMB-40..47, ENW-1..16), safety rules, PC checks |
| [features/upload-sessions.md](features/upload-sessions.md) | Go gateway: resumable uploads, quotas, file-type allow-list, clamd quarantine, Range downloads; every setting |
| [build-matrix.md](build-matrix.md) | Build/run/test per language, env vars, scans |
| [tutorials-quickstart.md](tutorials-quickstart.md) | Moved into [../tutorial.md](../tutorial.md) on 2026-11-12; a table maps each old section to its new place |
| [tutorials/README.md](tutorials/README.md) | Tutorial index: [contributor setup](tutorials/contributor-setup.md), [per-language compile/run/test](tutorials/language-dev-guide.md), [every Docker layout](../dockers.md), [run the signed release](tutorials/run-signed-release.md), [GPU Ollama](tutorials/gpu-ollama.md), [model picker](commands/ollama-models.md), [AMD GPU on Windows via the host Ollama](tutorials/host-ollama-amd.md), [decentralized gateway quick start](tutorials/decentralized-quickstart.md) |
| [language-roadmap.md](language-roadmap.md) | Which languages and why |
| [security/history-scan-2026-12-05.md](security/history-scan-2026-12-05.md) | RS-5 full-history secret scan of the public repositories (2026-12-05) and what is still open |
| [roadmap/UNIVERSAL-ROADMAP.md](roadmap/UNIVERSAL-ROADMAP.md) | Universal roadmap: every roadmap and to-do in one index, with generated totals and the 2026-12-05 owner goal map |
| [platform-roadmap.md](platform-roadmap.md) | Plan: language-aware peers, 4-container dev stacks, bundled images, gateway of gateways, MCP toolkits |
| [gui-roadmap.md](gui-roadmap.md) | Nodes and Gateways GUIs |
| [latency-roadmap.md](latency-roadmap.md) | Latency plan |
| [manual-test-procedure.md](manual-test-procedure.md) | How every PR is tested while CI is off: fast checks in the development session, Docker suites on the maintainer's PC (rules, bundle, one-at-a-time queue, recording results) |
| [production-readiness.md](production-readiness.md) | Launch checklist |
| [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) | Every requirement → owner → status → evidence |
| [MASTER-TODO.md](MASTER-TODO.md) | Every open goal in the project, grouped, with the document it came from (scan of all Markdown files, 2026-11-07) |
| [DECISIONS.md](DECISIONS.md) | Architecture decisions ADR-001 to ADR-027 for the whole repository (one copy since 2026-11-08, with a table of how the two old copies were renumbered) |
| [public-network.md](public-network.md) | Design for strangers' nodes: trust levels and the sensitive-prompt rule, bad-output checks, fake identities, reputation, quotas |
| [policies/README.md](policies/README.md) | Templates: acceptable use, contributor terms, incident response |
| [CHANGELOG.md](CHANGELOG.md) | Every addition, change, fix and removal, dated, newest first (Keep a Changelog) |
| [SECURITY-LOG.md](SECURITY-LOG.md) | Every security patch, hardening change, CVE remediation and accepted risk |

## Reference and older docs

| Document | Description |
|---|---|
| [GO_FILE_AGENT_HERMES_API.md](GO_FILE_AGENT_HERMES_API.md) | Requirements baseline for files, workspaces, agent runs and the Hermes integration in the Go gateway and Go node (what is built is in the `features/` pages) |
| [INTEGRATION_AUDIT_PREVIOUS_WORK.md](INTEGRATION_AUDIT_PREVIOUS_WORK.md) | 2026-11-04 audit of the earlier P2P work that was consolidated into this repository (historical) |
| [LICENSE_PROPOSAL.md](LICENSE_PROPOSAL.md) | License decision R-017: Apache 2.0 chosen 2026-11-02, with the original proposal kept for history |
| [architecture.md](architecture.md) | Detailed architecture (some parts describe planned behaviour) |
| [api-reference.md](api-reference.md), [network-api.md](network-api.md) | Older API pages kept for their request examples; superseded by [api/](api/README.md) |
| [API_SPECIFICATION.md](API_SPECIFICATION.md) | Outdated first design of the web API, kept as a record; do not build against it |
| [commands.md](commands.md) | CLI commands |
| [tutorials.md](tutorials.md) | Moved into [../tutorial.md](../tutorial.md) part 11 on 2026-11-12 |
| [DISTRIBUTED_MODEL_GUIDE.md](DISTRIBUTED_MODEL_GUIDE.md), [FRONTEND_ARCHITECTURE.md](FRONTEND_ARCHITECTURE.md) | Guides |
| [BEGINNERS_GUIDE.md](BEGINNERS_GUIDE.md) | Moved into [../tutorial.md](../tutorial.md) part 1 on 2026-11-12 |
| [history/README.md](history/README.md) | Frozen records of removed folders: `p2p-ai-model-network/` (removed 2026-11-12) and where its live parts went |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |
| [features/cluster-architecture.md](features/cluster-architecture.md), [features/latency-optimization.md](features/latency-optimization.md) | Feature notes |
| [features/node-gateway-tls.md](features/node-gateway-tls.md) | C++ and Rust node https/mTLS/pin to the gateway |
| [features/gateway-metrics.md](features/gateway-metrics.md) | All four gateways: Prometheus `/metrics` behind its own token; every metric and label |
| [features/request-and-project-caps.md](features/request-and-project-caps.md) | Go gateway: opt-in monthly request caps, per-project caps and the pre-dispatch token-estimate check |
| [features/tier-prompt-check.md](features/tier-prompt-check.md) | Go gateway tiered mode: lower-tier notes checked against the original prompt (Jidoka), `GATEWAY_TIER_PROMPT_CHECK` |
| [features/gateway-shared-state.md](features/gateway-shared-state.md) | Go gateway: Redis-shared rate limits, usage caps and API keys across replicas |
| [features/gateway-conformance.md](features/gateway-conformance.md) | Conformance suite: the same requests against the Go, Python, TypeScript and Rust gateways with a mock node; what it covers and how it is secure |
| [features/gateway-trust-levels.md](features/gateway-trust-levels.md) | All four gateways: `private`/`trusted`/`public` node levels, key `min_trust`, `X-P2P-Trust`, no fallback to lower levels; in Go also approval levels, Redis and workspace copies |
| [features/gateway-plan-signing.md](features/gateway-plan-signing.md) | Go gateway: signed execution plans for the distributed runtime, the plan key, and the shared Go/C++ test vector |
| [features/gateway-head-driver.md](features/gateway-head-driver.md) | Go gateway starts and supervises the C++ head driver and routes models with approved signed plans to it (opt-in) |
| [features/split-sessions.md](features/split-sessions.md) | Split (sharded) model sessions started by the gateway: pipelines file, signed per-request plans, the p2pshard head node, native Windows stages, and the desktop app's split helper |
| [features/gateway-structured-logs.md](features/gateway-structured-logs.md) | Go gateway: per-request access log, request ids (`X-Request-Id`) and JSON log format |
| [features/request-tracing.md](features/request-tracing.md) | Go gateway: opt-in OpenTelemetry request tracing (OTLP/HTTP JSON), the span tree, node-reported model stages, the local trace viewer of the volunteer setup; no prompts or secrets in spans |
| [features/node-output-token-cap.md](features/node-output-token-cap.md) | Nodes: `max_output_tokens` cap on generated tokens per job (NODE-SPEC 7) in all five languages |
| [features/node-windows-hardening.md](features/node-windows-hardening.md) | Nodes on Windows: real CPU utilisation (NODE-SPEC 8.1) and the C++ owner-only identity key ACL |
| [features/node-key-file.md](features/node-key-file.md) | Nodes: owner-only identity key file in all five languages (NODE-SPEC 2.1: 0600 or protected DACL at creation, no links, unsafe files tightened or refused) |
| [features/node-command-envelopes.md](features/node-command-envelopes.md) | Nodes: signed command envelopes parsed the same way in all five languages (NODE-SPEC 3.1: strict fields, overflow-free TTL check, replay cache on the decoded nonce; 42 shared vectors) |
| [features/node-model-disk-quota.md](features/node-model-disk-quota.md) | Nodes: `max_model_disk_gb`, the disk quota for `allow_pull` model downloads (NODE-SPEC 4.1) in all five languages |
| [features/node-resource-admission.md](features/node-resource-admission.md) | Nodes: resource admission (RAM use limit, memory fit check on load, no load on a busy machine; NODE-SPEC 4 and 8.2) in all five languages |
| [features/node-lifecycle.md](features/node-lifecycle.md) | Nodes: graceful shutdown, cancellation, bounded retries and jittered reconnect (NODE-SPEC 11) in all five languages |
| [features/node-ollama-url-policy.md](features/node-ollama-url-policy.md) | Nodes: `ollama_url` SSRF policy (URL grammar, address classes, `ollama_allow_remote`) in all five languages |
| [features/node-manager.md](features/node-manager.md) | **Deprecated 2026-11-17 (use the desktop app).** Node Manager: local dashboard and tray app for any node (status, start/stop, settings, enrollment token, log) |
| [features/model-catalog.md](features/model-catalog.md) | Go gateway model catalog: identity by SHA-256 digest, allow-listed registry sources, signed auto-provisioning of attached nodes |
| [features/gateway-scheduler.md](features/gateway-scheduler.md) | Go gateway scheduler: node states, per-GPU VRAM reservations, scored placement with explanations, drain/quarantine, idle-TTL unload |
| [features/node-macos-package.md](features/node-macos-package.md) | macOS app of the Python node and Node Manager (Apple Silicon): build, optional Developer ID signing and notarisation, per-user `install.sh`; not yet built on a Mac |
| [features/node-linux-package.md](features/node-linux-package.md) | Per-user Linux package of the Python node and Node Manager: reproducible tar.gz, `install.sh`, menu and sign-in entries, uninstall |
| [features/node-windows-installer.md](features/node-windows-installer.md) | Windows installer for the Python node and Node Manager: what it installs, how it is built and signed, how to verify a download |
| [features/node-approval.md](features/node-approval.md) | Go gateway: admin approval of attached nodes and the most hardware the gateway believes for each |
| [features/peer-capabilities.md](features/peer-capabilities.md) | Go gateway + all nodes: capability record v1 (OS, toolchains), `GET /v1/peers/capabilities`, and `requirements` routing |
| [features/sandbox-runner.md](features/sandbox-runner.md) | Go gateway `POST /v1/runs` + Go node + `p2psandbox`: run commands on a peer with no network, full execution evidence, archive in the artifact registry |
| [features/sandbox-sessions.md](features/sandbox-sessions.md) | Process sessions in the sandbox runner (`session_open`, `session_op`, feature `sessions_v1`): start, read, write to and stop long-running processes, Go node forwarding; runner half of the `shell-session` toolkit |
| [features/shell-session-tools.md](features/shell-session-tools.md) | Experimental `shell-session` toolkit of the Go gateway (`process_start`, `process_read`, `process_write`, `process_stop`, `process_list`, `session_close`): long-running processes for models in a node's sandbox runner, off unless `GATEWAY_SHELL_SESSIONS` |
| [features/tool-bundles.md](features/tool-bundles.md) | Tool bundles for agent runs (`bundle`: `dev-core`, `dev-services`, `dev-multi-os`, `review`, `desktop-commander`): a named tool set with a usage note, expanded to the tools the key may use; `GET /v1/agents/bundles` |
| [commands/federation-hub.md](commands/federation-hub.md) | `federation-hub`: the Go gateway as a federation hub; required settings, refused settings, exit codes |

| [features/sandbox-workspace-tools.md](features/sandbox-workspace-tools.md) | `exec-sandbox` and `git` workspace tools: run commands, tests and read-only git on a project's node copy in its sandbox runner (editors, `GATEWAY_EXEC`) |
| [features/desktop-commander-upstream.md](features/desktop-commander-upstream.md) | Opt-in: the real Desktop Commander server in its own runner image, four read-only `dc_*` tools with the server's tool list pinned |
| [features/test-matrix.md](features/test-matrix.md) | `test_matrix`: the project's tests on every Linux environment the network offers, one result per environment, never a merged verdict |
| [features/dev-images.md](features/dev-images.md) | dev-core sandbox images (Debian 12, UBI 9): git, gcc/g++/make, Python with pytest, Node.js for jobs; release SBOM and signing |
| [features/web-results.md](features/web-results.md) | Web app: the Results page lists a user's run outputs and exports and has a download button (`/api/artifacts`) |
| [features/toolchain-manifests.md](features/toolchain-manifests.md) | Go gateway: signed toolchain manifests of the official sandbox images raise a probed runner to the level `manifest` (`GATEWAY_TOOLCHAIN_MANIFEST_*`, `requirements.verification`) |
| [files/toolchain-manifest.md](files/toolchain-manifest.md) | The signed toolchain manifest of the official sandbox images and its cosign bundle: format, who changes it, risks |
| [features/probe-jobs.md](features/probe-jobs.md) | Go gateway: toolchain probe jobs check a runner's claimed toolchains before runs with requirements go to it (`GATEWAY_RUN_PROBE`) |
| [commands/p2pai.md](commands/p2pai.md) | `p2pai`: the command-line client; every global flag, command, variable and exit code (no `--key` flag by design) |
| [commands/p2p-accounts.md](commands/p2p-accounts.md) | `p2p-accounts`: the universal account service; every `ACCOUNTS_*` variable, exit codes, audit events, examples |
| [commands/account-passkey-browser.md](commands/account-passkey-browser.md) | `scripts/account_passkey_browser.mjs`: passkey sign-in on the real account service in headless Chromium with a virtual authenticator |
| [commands/account-service-smoke.md](commands/account-service-smoke.md) | `scripts/account_service_smoke.py`: builds and drives the real account service through sign-in, tokens, replay, restart and disable |
| [commands/web-accounts-e2e.md](commands/web-accounts-e2e.md) | `scripts/web_accounts_e2e.py`: the website signs in with a real account service and chats through a real gateway (21 checks) |
| [commands/gateway-accounts-e2e.md](commands/gateway-accounts-e2e.md) | `scripts/gateway_accounts_e2e.py`: a real Go gateway accepts tokens from the real account service (14 checks) |
| [commands/contributor-desktop-e2e.md](commands/contributor-desktop-e2e.md) | `scripts/contributor_desktop_e2e.py`: desktop contributor path (account service + gateway node port + `p2pnode --contributor`, 23 checks) |
| [commands/tandemforge-accounts-e2e.md](commands/tandemforge-accounts-e2e.md) | `scripts/tandemforge_accounts_e2e.mjs`: TandemForge signs in with a real account service through its UI and reaches a real gateway with the account token (23 checks) |
| [commands/hub-accounts-e2e.md](commands/hub-accounts-e2e.md) | `scripts/hub_accounts_e2e.py`: a federation hub announces its account service to a member and passes revocations on (13 checks) |
| [commands/p2psandbox.md](commands/p2psandbox.md) | `p2psandbox`: the sandbox runner; every flag, variable, socket route and exit code |
| [commands/volunteer-setup.md](commands/volunteer-setup.md) | `deploy/volunteer/setup.sh`: one-command setup of the all-in-one volunteer stack, every option and exit code |
| [commands/volunteer-setup-ps1.md](commands/volunteer-setup-ps1.md) | `deploy/volunteer/setup.ps1`: run the volunteer setup from PowerShell (finds Git Bash, passes options to `setup.sh`) |
| [commands/isolation-probe.md](commands/isolation-probe.md) | `deploy/volunteer/isolation_probe.py`: proves from inside a container that its network reaches no LAN, router, host or metadata address |
| [commands/volunteer-stack-check.md](commands/volunteer-stack-check.md) | `scripts/volunteer_stack_check.py`: API, chat and code-job checks of a running all-in-one stack over HTTPS |
| [commands/volunteer-stack-e2e.md](commands/volunteer-stack-e2e.md) | `scripts/volunteer_stack_e2e.sh`: end-to-end test of the all-in-one stack with a host canary (test machines only) |
| [commands/volunteer-compare.md](commands/volunteer-compare.md) | `scripts/volunteer_compare.sh` and `.py`: today's peer-node layout against the all-in-one stack, measured by the same code (test machines only) |
| [commands/sandbox-session-e2e.md](commands/sandbox-session-e2e.md) | `scripts/sandbox-session-e2e.sh`: end-to-end check of process sessions in a real, locked-down runner container (server and client over loopback, no network, REPL, nothing left after close, idle close) |
| [commands/desktop-commander-stack-e2e.md](commands/desktop-commander-stack-e2e.md) | `scripts/desktop_commander_stack_e2e.py`: the `dc_*` tools on a real Go gateway, node and Desktop Commander runner (PDF read, search, refusals) |
| [commands/test-matrix-stack-e2e.md](commands/test-matrix-stack-e2e.md) | `scripts/test_matrix_stack_e2e.py`: `test_matrix` on a real Go gateway with one Go node and runner per Linux image (per-environment results, a distribution-only failure, a changed copy) |
| [commands/shell-session-stack-e2e.md](commands/shell-session-stack-e2e.md) | `scripts/shell_session_stack_e2e.py`: the `shell-session` tools on a real Go gateway, Go node and sandbox runner (server and client, no internet, REPL, hostile arguments, runner held and freed) |
| [commands/python-node-delta-e2e.md](commands/python-node-delta-e2e.md) | `scripts/python_node_delta_e2e.py`: the Python node (the one TandemForge embeds) brings a copy's changes back (`delta_v1`) through a real Go gateway |
| [commands/tandemforge-gateway-mission-e2e.md](commands/tandemforge-gateway-mission-e2e.md) | `scripts/tandemforge_gateway_mission_e2e.py`: TandemForge missions on a real Go gateway, Go node and sandbox runner (only tracked files without secrets sent, tests in the sandbox, fix back for review, reuse and clean-up); `--ui` also clicks through TandemForge's gateway panel in Chromium, Stop included |
| [commands/tracing-e2e.md](commands/tracing-e2e.md) | `scripts/tracing_e2e.py`: the gateway's request tracing against a real Jaeger, span tree and no-leak checks |
| [configuration/deploy-compose.md](configuration/deploy-compose.md) | `deploy/compose.yml`: the integration test stack (gateway, node, mock Ollama, optional sandbox); every variable and hardening key |
| [features/content-security-policy.md](features/content-security-policy.md) | Web app: per-request nonce CSP (no `unsafe-inline` scripts) |
| [features/mfa.md](features/mfa.md) | Web app: two-factor authentication (TOTP, recovery codes, admin policy) |
| [features/password-hashing.md](features/password-hashing.md) | Web app: Argon2id evaluation, hash migration, FIPS option |
| [features/per-user-gateway-keys.md](features/per-user-gateway-keys.md) | Web app: one gateway key per web user, encrypted at rest, rotated and revoked |
| [configuration/web-env.md](configuration/web-env.md) | Web app: every environment variable, defaults and security impact |
| [configuration/local-ci.md](configuration/local-ci.md) | `scripts/local-ci.json`: repositories, allowed authors and checks for the local checker, key by key |
| [features/project-instructions.md](features/project-instructions.md) | Web app: project instructions and defaults on the OpenAI- and Ollama-compatible APIs (`X-P2P-Project`) |
| [features/onboarding.md](features/onboarding.md) | Web app: the Getting started page for new accounts and its progress API |
| [features/support-page.md](features/support-page.md) | Web app: the public "Support the network" page for compute contributors |
| [features/health-endpoints.md](features/health-endpoints.md) | Web app: `/api/health` liveness versus `/api/health/inference` readiness |
| [features/gateway-api-routes.md](features/gateway-api-routes.md) | Go gateway: live per-key model catalog and allow-lists, `/v1/completions`, embeddings, `/api/show`, `/api/ps`, admin `/api/pull` |
| [features/gateway-admin-gui.md](features/gateway-admin-gui.md) | Go gateway: `/admin` operator GUI (cluster map, live jobs, node approvals, config wizard with presets) and its admin API |
| [features/ci-security-scanning.md](features/ci-security-scanning.md) | CI gitleaks, trivy image and config scans, SHA-pinned Actions and scanners |
| [features/fuzz-testing.md](features/fuzz-testing.md) | Fuzz tests: the Go gateway's JSON inputs (chat requests, plan requests, node-port messages, node results, Redis records) and a map to the C++ runtime's fuzz targets |
| [commands/p2p-stage-head.md](commands/p2p-stage-head.md) | `p2p_stage_head`: run the head stage of a sharded model with a gateway-signed plan against a stage worker over mTLS |
| [commands/p2pshard.md](commands/p2pshard.md) | `p2pshard`: head node of a split model; registers with the gateway, verifies signed requests and runs `p2p_stage_head` per request |
| [commands/split-session-e2e.md](commands/split-session-e2e.md) | `scripts/split_session_e2e.py`: whole split-session path on one host (gateway, p2pshard, head, tail) with a real model |
| [commands/p2psplit.md](commands/p2psplit.md) | `p2psplit`: the split helper behind the desktop app's "Split a big model across my GPUs"; prepares keys and the gateway pipeline, runs both stages on this computer's GPUs |
| [commands/split-helper-e2e.md](commands/split-helper-e2e.md) | `scripts/split_helper_e2e.py`: end-to-end test of the split helper, native or with the real volunteer gateway |
| [commands/cpu-bench.md](commands/cpu-bench.md) | `scripts/cpu_bench.py`: times a loopback Ollama on fixed agent-sized prompts (prefill and decode separately, prefix reuse, parallel slots) |
| [commands/capacity-model.md](commands/capacity-model.md) | `scripts/capacity_model.py`: offline arithmetic behind the 2026-12-03 brainstorm (KV per token, decode roofline, slots, model fit, Auto score, tier ladder, pipeline balance, voting, Erlang C, Strassen, golden-section, speculative decoding); generates `brainstorm/calculations.md` |
| [commands/ollama-replay.md](commands/ollama-replay.md) | `deploy/ollama_replay.py` and `deploy/compose.replay.yml`: record and replay model answers between node and Ollama, so engine-only eval rounds take minutes (test only) |
| [commands/latency-baseline.md](commands/latency-baseline.md) | `scripts/latency_baseline.py` and `docker-p2p --latency-baseline N`: latency stage 0 baseline; fixed requests, then count, mean, p50 and p95 of the gateway's latency histograms |
| [commands/p2p-test-report.md](commands/p2p-test-report.md) | `--report` and `--logs` for the Docker tests: JSON test report (commit, host, Docker, model digest, steps), saved container logs, `doctor` Docker checks |
| [commands/p2p-docker-sharded.md](commands/p2p-docker-sharded.md) | `scripts/p2p.py docker-sharded`: gateway-signed plan, head and tail stages in two containers over mTLS, real pinned model |
| [commands/p2p-docker-selftrain.md](commands/p2p-docker-selftrain.md) | `scripts/p2p.py docker-selftrain`: idle evaluation jobs from two node containers opted in with `P2P_NODE_SELF_TRAINING=1` (mock Ollama, no host port) |
| [commands/p2p-docker-multi.md](commands/p2p-docker-multi.md) | `scripts/p2p.py docker-multi`: two nodes with their own mock Ollamas; per-model routing, failover, node stop and same-identity restart |
| [commands/p2p-docker-hub-site.md](commands/p2p-docker-hub-site.md) | `scripts/p2p.py docker-hub-site`: hub mode, the federation test stack plus the Federation Hub site; the site's hub view, cluster changes, project chats through the hub's pool, project privacy at the hub |
| [commands/p2p-docker-federation.md](commands/p2p-docker-federation.md) | `scripts/p2p.py docker-federation`: a federation hub and two member gateways with their own nodes and mock Ollamas; enrollment, approval, effective trust, routing by level, revocation, hub restart |
| [commands/p2p-docker-negative.md](commands/p2p-docker-negative.md) | `scripts/p2p.py docker-negative`: a rogue gateway's forged commands to a real node, rogue-node attacks on the gateway, a stale node |
| [commands/p2p-docker-restart.md](commands/p2p-docker-restart.md) | `scripts/p2p.py docker-restart`: gateway and node restarts and key rotations, fail-closed refusal of an untrusted gateway key, no stale jobs |
| [commands/runtime-fuzz-targets.md](commands/runtime-fuzz-targets.md) | `fuzz_<target>` and `fuzz_<target>_libfuzzer`: the C++ runtime's fuzz targets, every option, exit codes, examples |
| [commands/p2pmanager.md](commands/p2pmanager.md) | `python -m p2pmanager`: node dashboard and tray app; every option, exit code and route |
| [commands/build-node-macos.md](commands/build-node-macos.md) | `packaging/macos/build.sh`: build, sign, notarise and package the macOS app; every option and variable |
| [commands/build-node-linux.md](commands/build-node-linux.md) | `packaging/linux/build.sh`: build, test and package the Linux node package; every option and output |
| [commands/build-node-windows.md](commands/build-node-windows.md) | `packaging/windows/build.ps1`: build, test, sign and package the node installer; every parameter and output |
| [commands/make-tiny-qwen3moe.md](commands/make-tiny-qwen3moe.md) | `make_tiny_qwen3moe.py`: write a tiny random Qwen3 MoE GGUF test fixture for the sharded runtime |
| [commands/p2p-stage-worker.md](commands/p2p-stage-worker.md) | `p2p_stage_worker`: serve the tail stage of a sharded model over mTLS; every flag, exit code and log event |
| [configuration/docker-compose.md](configuration/docker-compose.md) | Root `docker-compose.yml`: every service, variable and security setting |
| [configuration/volunteer-compose.md](configuration/volunteer-compose.md) | `deploy/volunteer/compose.yml`, overlays and `.env`: profiles, networks, every setting and secret |
| [configuration/nexus-fabric.md](configuration/nexus-fabric.md) | `GATEWAY_ENGINE_ROUTING`, `GATEWAY_AUTO_CLUSTERS`, `GATEWAY_CLUSTER_*` and the `X-P2P-Engine-Policy` / `X-P2P-Route` headers |
| [configuration/gateway-settings-env.md](configuration/gateway-settings-env.md) | `deploy/volunteer/gateway-settings.env`: gateway settings the desktop app saved for one setup, and the rules for them |
| [configuration/gateway-tracing.md](configuration/gateway-tracing.md) | `GATEWAY_TRACING_*`: every request-tracing key of the Go gateway with its security impact |
| [configuration/peer-node-compose.md](configuration/peer-node-compose.md) | `deploy/peer-node/compose.yml`: a compute supplier's node + Ollama attached to a remote gateway |
| [configuration/sharded-compose.md](configuration/sharded-compose.md) | `deploy/sharded/compose.yml` and `deploy/Dockerfile.stage`: the two-container sharded inference test harness |
| [configuration/gateway-sharded-pipelines.md](configuration/gateway-sharded-pipelines.md) | `GATEWAY_SHARDED_PIPELINES_FILE`: the split models the gateway signs plans for, every key |
| [configuration/p2pshard.md](configuration/p2pshard.md) | p2pshard's JSON config: every key, secrets, complete example |
| [configuration/compose-multi.md](configuration/compose-multi.md) | `deploy/compose.multi.yml`: the two-node test overlay on `deploy/compose.yml`, every key and its security effect |
| [configuration/compose-hub-site.md](configuration/compose-hub-site.md) | `deploy/compose.hub-site.yml`: the hub mode test overlay (site, site keys, site smoke), every key and its security effect |
| [configuration/compose-federation.md](configuration/compose-federation.md) | `deploy/compose.federation.yml`: the federation test overlay (hub, two members, test PKI and token services, smoke), every key and its security effect |
| [configuration/compose-federation-reach.md](configuration/compose-federation-reach.md) | `deploy/compose.federation-reach.yml`: TEST ONLY overlay for `docker-federation --via-reach`. The hub is behind one NAT and the members behind another, joined only through a relay (ADR-026 phase 3a). |
| [configuration/compose-negative.md](configuration/compose-negative.md) | `deploy/compose.negative.yml`: the negative test overlay (rogue gateway, node pointed at it, smoke), every key |
| [configuration/compose-restart.md](configuration/compose-restart.md) | `deploy/compose.restart.yml`: the restart and key-rotation test overlay (gateway state file, per-phase smoke, keytool), every key |
| [commands/peer-node-setup.md](commands/peer-node-setup.md) | `deploy/peer-node/setup.sh` / `setup.ps1`: one-command setup of a peer node; every option, files, exit codes |
| [configuration/gateway-compose.md](configuration/gateway-compose.md) | `deploy/gateway/compose.yml`: the public gateway peer nodes attach to (TLS on both ports, approval on) |
| [configuration/protocol-buf-yaml.md](configuration/protocol-buf-yaml.md) | `protocol/control/buf.yaml`: lint and breaking rules for `control.proto`, with the reason for each |
| [commands/peer-node-tls-test.md](commands/peer-node-tls-test.md) | `scripts/peer-node-tls-test.sh`: public gateway + installer-built peer node over TLS on one Linux host |
| [testing/setup-ps1-pc-check-plan.md](testing/setup-ps1-pc-check-plan.md) | Check plan for the Windows PC: `setup.ps1` single node and multi-OS (steps, pass criteria) |
| [testing/two-host-tls-test-plan.md](testing/two-host-tls-test-plan.md) | Test plan: node and gateway on two machines over TLS (stages, steps, pass criteria) |
| [testing/discovery-test-plan.md](testing/discovery-test-plan.md) | Test plan: node auto discovery and gateway re-selection on real hosts (setup, steps, pass criteria) |
| [features/gateway-replicas.md](features/gateway-replicas.md) | Several Go gateway replicas with attached nodes: design, phases; phase 1 (shared node approvals and signing key) and phase 2 as the replica relay (`GATEWAY_REPLICA_RELAY`) built |
| [features/job-failover.md](features/job-failover.md) | Failover of a running job to another node (`GATEWAY_JOB_FAILOVER`): bounded moves, trust and digest rules, streams end with `job_moved_restart_required` |
| [configuration/gateway-job-failover.md](configuration/gateway-job-failover.md) | The three `GATEWAY_JOB_FAILOVER*` keys |
| [features/decentralized-network-design.md](features/decentralized-network-design.md) | Design: opt-in decentralized discovery (signed advertisements, node-measured latency), public network access, node opt-out, and the `decentralized/` project (TypeScript gateway, React app, admin view), threat model and phases (ADR-021) |
| [features/reach-mode.md](features/reach-mode.md) | Reach mode switch (2026-12-12, PRC-B-38): `GATEWAY_REACH_MODE` and node.json `reach_mode` (auto, public, off; only turns reach settings off), shown on the desktop Connectivity page; LAN told apart from direct in per-link stats (`net=lan`) |
| [features/nat-traversal-design.md](features/nat-traversal-design.md) | Design (accepted 2026-11-16, ADR-026): auto-connect without port forwarding: connectivity ladder (LAN, port-forwarded, router mapping, STUN hole punching over QUIC, relay), one Go agent at the edge for every gateway and node language, rendezvous on directories and hubs, threat model, phases and the maintainer's open questions |
| [features/multi-upstream-dev-orchestrators-plan.md](features/multi-upstream-dev-orchestrators-plan.md) | Plan (accepted 2026-12-01, ADR-039): Go nodes serving several gateways or Dev-Orchestrators (main first or parallel, bounded queues), the owner-only Dev-Orchestrator role with measured class slots and sandbox-OS tools slots, threat model, phases M0-M6, choices O1-O5 |
| [features/nexus-engine-integration-design.md](features/nexus-engine-integration-design.md) | Design (accepted 2026-11-23, ADR-033): Nexus Engine models as a Go node backend (proxy first, native runtime after a parity gate), the P2P-AI profile inside Nexus Engine, developer API groups, gateway-run tool loops, OS-named toolkits (`linux:filesystem`), the tool share connector for coding agents, threat model, phases N0-N10 and choices N1-N8 |
| [features/nexus-network-runtime-plan.md](features/nexus-network-runtime-plan.md) | Plan (accepted 2026-12-01, ADR-038): Nexus Engine preferred on nodes when found, a Nexus stage worker for split sessions with the C++ runtime as fallback, Nexus capabilities across the network, P2P-AI node and gateway inside NEXUS Desktop, advert-field catch-up, choices X1-X5 |
| [features/multi-upstream-nodes.md](features/multi-upstream-nodes.md) | Go node serving several gateways or Dev-Orchestrators (ADR-039 M1a scheduler 2026-12-01, M1b sessions 2026-12-02): one job cap for all, main-first or parallel, bounded queues, model-load guard, per-upstream keys, pins and work folders, config keys |
| [features/nexus-parity-gate.md](features/nexus-parity-gate.md) | NEXUS Engine parity gate per model (ADR-038 E3, built 2026-12-02): the check against Ollama, the reviewed pass list, how the node and gateway read it |
| [commands/nexus-parity-gate.md](commands/nexus-parity-gate.md) | `scripts/nexus_parity_gate.py`: `run`, `check` and `add`, every option, exit codes |
| [files/nexus-parity-pass-list.md](files/nexus-parity-pass-list.md) | `deploy/nexus/parity-pass-list.json`: format, every key, entries, how to add one and who approves |
| [features/nexus-model-engine.md](features/nexus-model-engine.md) | Go node model engine (ADR-038 E1a, built 2026-12-01): prefers a NEXUS Engine proxy found by its P2P-AI profile handshake, falls back to Ollama; config keys, capabilities, entrypoint variables |
| [features/universal-sandbox-and-flows-design.md](features/universal-sandbox-and-flows-design.md) | Design (accepted 2026-11-23, ADR-035): universal sandbox container on by default, one project copy per kind (universal, Linux, Windows, macOS) synced through gateway draft lines, the `P2P-AI.md` flow file and presets, new containers, threat model, phases U0-U9, choices S1-S6 |
| [features/engine-routing-and-auto-clusters.md](features/engine-routing-and-auto-clusters.md) | Engine lanes (Ollama vs NEXUS proxy/native/slice), heavy/light engine routing, climb-up/down/custom routes, automatic clusters by engine pool (NR-1..NR-4, built 2026-12-05, opt-in) |
| [features/sched-replay.md](features/sched-replay.md) | EV-1 offline replay of a trace against scheduler weights: p50/p95 latency, wait, utilisation, fairness; EV-2 search stub (PRC-G-29, 2026-12-12) |
| [commands/sched-replay.md](commands/sched-replay.md) | `sched-replay --trace --weights [--fleet --baseline --json]` |
| [features/sync-fabric.md](features/sync-fabric.md) | Sync fabric building blocks (NR-11, built 2026-12-05, not wired yet): hybrid logical clocks, CRDT task boards with claims, Merkle anti-entropy digests, signed replay-checked envelopes |
| [features/licence-routing.md](features/licence-routing.md) | Licence selection, detection and routing (ADR-046/047, page 12): registry, 17-licence/11-flag vocabulary, flow file `licence` block (built 2026-12-04), routing outcomes, CLI flags, checkbox UI, project licence auto-detect (LIC-8) and per-project licence blocks (LIC-9, 2026-12-05) |
| [features/network-capabilities-brainstorm.md](features/network-capabilities-brainstorm.md) | Brainstorm (2026-11-23): further network capabilities with and without Nexus Engine (community CI, attestations, remote dev environments, agent teams, batch API, ToolCards per stage, task contracts) |
| [brainstorm/Brainstormed.md](brainstorm/Brainstormed.md) | **Deep-research brainstorm (2026-12-03, Pass 5)**: index of ideas D1-D30 and EV-1 to EV-4, north star, evidence labels, experiment queue; links pages 01-12 (proposed ADR-040 to ADR-047) |
| [brainstorm/01-runtime-math-and-throughput.md](brainstorm/01-runtime-math-and-throughput.md) | Brainstorm: faster tokens and parallel prompts on one loaded copy, exact KV accounting, smaller resident models, Strassen/AlphaTensor, Gaussian, Pythagorean, Fibonacci, thermodynamics, the assembly line, quantum mimicry, speculative decoding (RT-1 to RT-8) |
| [brainstorm/02-auto-benchmark-and-recommendation.md](brainstorm/02-auto-benchmark-and-recommendation.md) | Brainstorm (proposed ADR-040): Auto benchmark and configuration, universal recommendation score, knapsack packing, signed universal model descriptor |
| [brainstorm/03-mid-prompt-and-long-horizon-agents.md](brainstorm/03-mid-prompt-and-long-horizon-agents.md) | Brainstorm: small models on projects beyond the context window, plan/act/verify loop, central plan, network steering, post-prompt test, debug and search (MP-1 to MP-6) |
| [brainstorm/04-nexus-integration-and-engine-routing.md](brainstorm/04-nexus-integration-and-engine-routing.md) | Brainstorm (proposed ADR-041): NEXUS engine classes in adverts, heavy/light engine routing, dual-engine volunteers, conversion jobs, multi-OS dev profile (NX-1 to NX-6) |
| [brainstorm/05-auto-clustering.md](brainstorm/05-auto-clustering.md) | Brainstorm (proposed ADR-042): automatic clusters by tier, engine pool and shard, sized by Erlang C |
| [brainstorm/06-repo-split-private-master.md](brainstorm/06-repo-split-private-master.md) | Brainstorm (proposed ADR-043): P2P-AI-Private for the master gateway and frontend, admin scopes, history scan, private IDE mirror (RS-0 to RS-7) |
| [brainstorm/07-tool-only-nodes-and-sync.md](brainstorm/07-tool-only-nodes-and-sync.md) | Brainstorm (proposed ADR-044): tool-only nodes as run orchestrators, one sync fabric (Merkle anti-entropy, workspaces, CRDT boards, swarm artifacts) |
| [brainstorm/08-private-frontend-and-routing-studio.md](brainstorm/08-private-frontend-and-routing-studio.md) | Brainstorm (proposed ADR-045): the P2P-AI-Private web frontend, goals/tasks/roadmaps, routing profiles over every engine combination, till-solved and ladder strategies with cost math |
| [brainstorm/09-terminal-and-cli-chat-app.md](brainstorm/09-terminal-and-cli-chat-app.md) | Brainstorm: the text-only terminal chat loop (read → search → patch → test → verify, sandbox by default, `--json` events and exit codes) and `p2pai chat` as a first-class command line over the same gateway contract (D23, D24) |
| [brainstorm/10-develop-tab.md](brainstorm/10-develop-tab.md) | Brainstorm: the reserved desktop "develop" tab — archive/project/chat display, planning (goals → milestones → tasks → agents) and roadmap, a split brainstorm/research pane, the swarm graph and credits — with an IDE/ADE hybrid kept as its own app and the tab as the shared front door (D25, D26) |
| [brainstorm/11-source-attribution-scraping.md](brainstorm/11-source-attribution-scraping.md) | Brainstorm: a source record that travels with every answer (commit not branch, terms at fetch time, exact attribution text), AI scraping by default with optional local scraping, multiple independent sources, and the licence/terms rule the person who ships approves (D27, D28) |
| [brainstorm/12-license-selection-and-routing.md](brainstorm/12-license-selection-and-routing.md) | Brainstorm: the end user accepts licences as checkboxes per project and per request, the network detects what a model is licensed under without guessing, and requests are refused or escalated when a model's licence conflicts with the project's (D29, D30) |
| [brainstorm/13-barebone-sandboxed-node.md](brainstorm/13-barebone-sandboxed-node.md) | Design (2026-12-04): one sandboxed runner with the same posture as a Docker container on every OS — the Codex Windows sandbox reused through one pinned helper, a Linux helper (Landlock + seccomp + cap-drop, no network), a no-egress egress proxy for web/Playwright, and cross-distro confiner plugins behind one JSON contract |
| [brainstorm/15-auto-recommendation-implementation.md](brainstorm/15-auto-recommendation-implementation.md) | **Implementation (2026-12-05, gateway Go)**: optional UMD catalog block + pure recommendation engine + `GET /v1/admin/recommend` admin route and its tests; follow-ups (CLI command, measured bench priors, desktop wiring) listed on the page |
| [brainstorm/calculations.md](brainstorm/calculations.md) | Generated numbers for the brainstorm (do not edit by hand) |
| [brainstorm/research-sources.md](brainstorm/research-sources.md) | Every external source the brainstorm read, its licence and what it changed |
| [features/master-gateway-design.md](features/master-gateway-design.md) | Design (accepted 2026-11-21, ADR-032): private master gateway on a Cloudflare domain that gateways and P2P-AI-Stuns register with, signed STUN lists, opt-out for gateways and nodes, the setup STUN list with the "Use TandemForge template" preset (phase 1 built), the master on/off switch on gateways and `serve_master` on nodes (phase 2 built), phases and the answers M1-M7 |
| [features/universal-accounts-design.md](features/universal-accounts-design.md) | Design (accepted 2026-11-17, ADR-030): one account for every participating gateway, the IDE and TandemForge; home account service beside a hub, 5-minute per-gateway tokens, encrypted temporary copies that sync back, git history; choices U1-U6 |
| [features/account-service.md](features/account-service.md) | Universal accounts phase A1 (2026-11-17): the Go `p2p-accounts` service: email/password/TOTP accounts, sign-in page with PKCE, rotating refresh tokens, 5-minute Ed25519 tokens per gateway with pairwise ids, admin API, audit log |
| [features/python-node-reach.md](features/python-node-reach.md) | The Python node's built-in relay dial and direct QUIC path through both NATs (ADR-026 phase 2b): `reach` in `node.json` instead of a separate `p2preach dial`; TLS end to end; aioquic optional |
| [features/desktop-account-sign-in.md](features/desktop-account-sign-in.md) | Universal accounts phase A3, desktop (2026-11-23): Account page, loopback PKCE sign-in, refresh token in the OS keychain, sessions, own-gateway check |
| [features/web-account-sign-in.md](features/web-account-sign-in.md) | Universal accounts phase A3, web (2026-11-22): "Sign in with a P2P-AI account" on the website, chats with the account's own gateway token |
| [features/gateway-universal-accounts.md](features/gateway-universal-accounts.md) | Universal accounts phase A2a (2026-11-17): the Go gateway accepts account tokens (`GATEWAY_ACCOUNTS_*`), scopes per route, a per-account user key |
| [features/reach-portmap.md](features/reach-portmap.md) | Router port mapping with PCP and NAT-PMP (ADR-026 phase 4): opt-in `p2preach serve --portmap`, only the agent's own ports, short leases deleted on stop, threat model R9; phase 4b TLS-over-TCP direct path (`--punch-tcp`) for networks that block UDP |
| [features/reach-rendezvous.md](features/reach-rendezvous.md) | The HTTPS reach rendezvous (ADR-026 phase 3b): hole-punch signaling as a fallback beside the relays, or alone; protocol `/v1/reach/*`, shared vectors, threat model, `p2preach rendezvous`, the Go gateway and hub, the directory |
| [features/decentralized-protocol.md](features/decentralized-protocol.md) | Phase 1a library: signed gateway advertisement, signed latency probe, canonical JSON, endpoint rules, test vectors (`decentralized/protocol`) |
| [features/decentralized-directory.md](features/decentralized-directory.md) | Phase 1b: the discovery directory service (publish and list signed advertisements, replay rule, caps, rate limit, settings) |
| [features/discovery-advertise.md](features/discovery-advertise.md) | Phase 1c: the Go gateway publishes a signed advertisement to discovery directories and answers a signed latency probe (off by default); settings, routes, security |
| [features/discovery-client-access.md](features/discovery-client-access.md) | ADR-028 C1: a gateway lists itself for users with a signed `client_access` block in its advert (off by default); block rules, settings, security |
| [features/node-output-checks.md](features/node-output-checks.md) | Rank 9b: known-answer canaries and duplicate checks of public nodes' output, strikes into reputation. |
| [features/contributor-accounts.md](features/contributor-accounts.md) | PRC-B-31..33: contributor accounts with MFA bound to node keys (`GATEWAY_CONTRIBUTOR_ACCOUNTS`, off by default), combined score, credits ledger shared by replicas in Redis. |
| [features/contributor-credits.md](features/contributor-credits.md) | Rank 9c: contributor credits with no money (ledger, holding period, voided by strikes, spent past the cap) and the contributor terms version in approvals. |
| [features/node-reputation.md](features/node-reputation.md) | Rank 9a: reputation of public nodes, slow start and quarantine of a bad record (`GATEWAY_REPUTATION`, off by default). |
| [features/open-enrollment.md](features/open-enrollment.md) | Phase 3a: nodes may attach without the enrollment token, at public trust only and capped (off by default). |
| [features/public-consume.md](features/public-consume.md) | Phase 3b: the federation hub accepts members without a token at public trust only, capped (off by default). |
| [features/decentralized-web.md](features/decentralized-web.md) | Phase 5: `decentralized/web`, the mobile-first React app served by the main gateway with a strict CSP. |
| [features/decentralized-accounts.md](features/decentralized-accounts.md) | Email and password accounts on the decentralized gateway and web app (`DGW_ACCOUNTS`): sign-up, sessions, two-step sign-in, operator accounts page. |
| [features/p2p-web-decentralized-network.md](features/p2p-web-decentralized-network.md) | P2P-Web admin page **Decentralized network**: nodes, other gateways with reputation, recommendations, attach a node and federation from a decentralized gateway. |
| [features/decentralized-gateway.md](features/decentralized-gateway.md) | Phase 4a: `decentralized/gateway`, the TypeScript main gateway with discovery advertising and a signed probe. |
| [features/public-offer-auto.md](features/public-offer-auto.md) | Phase 3d: `GATEWAY_PUBLIC_OFFER` finds the open hub by itself from discovery (verified adverts, own latency probe, random among the fastest). |
| [features/public-offer.md](features/public-offer.md) | Phase 3c-2: a gateway joins an open hub without a token; only nodes that opted in serve public work. |
| [features/node-discovery.md](features/node-discovery.md) | Phase 1d (Go node): `discovery: suggest` and `p2pnode --discover`, and `serve_public_network` (default off) refusing public-network commands |
| [features/federation-design.md](features/federation-design.md) | Design: federation v1 (gateway of gateways): opt-in members, outbound link, two-command allow-list, effective trust, slices; the maintainer's decisions of 2026-11-12 and the Federation Hub design (site links, nested hubs, clusters, project placement; section 9) |
| [features/network-map.md](features/network-map.md) | The whole network drawn from the Federation Hub site down to hubs, clusters, gateways, the five node types and each node's services, with the trust level and the data on every link |
| [features/federation-hub.md](features/federation-hub.md) | Federation hub in the Go gateway (phase 7b): member listener, enrollment tokens, approval, routing to members by effective trust, re-validated answers, admin routes |
| [features/federation-member.md](features/federation-member.md) | Federation member in the Go gateway (phase 7a): outbound hub link, member protocol, signed `fed_infer`, `fed_cancel` and opt-in `fed_experience`, capacity records, effective trust, caps, admin status and leave |
| [files/requirements-gui.md](files/requirements-gui.md) | Node Manager tray dependencies: pinned, hashed, licences, how to update |
| [files/windows-installer-files.md](files/windows-installer-files.md) | `packaging/windows/`: hashed build requirements, PyInstaller spec, Inno Setup script; every entry and setting |
| [files/stage-worker-files.md](files/stage-worker-files.md) | Stage worker identity seed, trust file and plan ledger: formats, permissions, rotation |
| [commands/ci-install-scanners.md](commands/ci-install-scanners.md) | `scripts/ci-install-scanners.sh`: install pinned, hash-verified gitleaks and trivy |
| [commands/gateway-conformance.md](commands/gateway-conformance.md) | `P2P-AI-Gateways/conformance/run.py`: run the gateway conformance suite; every option, exit codes, examples |
| [commands/compose-hardening-check.md](commands/compose-hardening-check.md) | `scripts/compose-hardening-check.py`: check every Compose service for capabilities, seccomp, read-only root and resource limits (static or running) |
| [commands/release.md](commands/release.md) | `scripts/release.py`: build, package (image tarballs, SBOMs, source), trivy-scan, publish, product archives, cosign-sign and verify a release |
| [commands/backup.md](commands/backup.md) | `scripts/backup.py`: back up, verify and restore a stack's Docker volumes (gateway keys and state, web database, node identity) |
| [commands/local-ci.md](commands/local-ci.md) | `scripts/local_ci.py`: one pass over main and open PRs, check the config, show results, print the Task Scheduler line |
| [commands/smoke-toolkits.md](commands/smoke-toolkits.md) | Real run of the gateway-side toolkits (context imports/tasks, task board, suggest_tools, approval run) against a running gateway |
| [commands/smoke-web.md](commands/smoke-web.md) | `deploy/smoke_web.py` (service `web-e2e`, profile `webtest`): real-stack check of `web_fetch` through the gateway, the Go node, the web runner and the egress proxy; switch per key role, a page as untrusted text, refusals, chat completions, optional agent run with an approval |
| [commands/smoke-autopilot.md](commands/smoke-autopilot.md) | `deploy/smoke_autopilot.py`: real end-to-end run of Autopilot and Auto Improve (real node and model, approvals, dossier, kill switch) |
| [commands/autopilot-log-replay.md](commands/autopilot-log-replay.md) | `scripts/autopilot_log_replay.py`: replay analysis of archived Autopilot eval logs (token split per round, stall-limit replay); no model, read only |
| [commands/check-autopilot-evals.md](commands/check-autopilot-evals.md) | `scripts/check_autopilot_evals.py`: checks that every Autopilot eval task fails as shipped and passes with its reference fix |
| [commands/decentralized-run.md](commands/decentralized-run.md) | `decentralized/run.mjs`: setup, test and start the decentralized gateway and web app, write an original node's config, run a local directory, and check that the original nodes and Go federation hub connect |
| [tutorials/decentralized-quickstart.md](tutorials/decentralized-quickstart.md) | Tutorial: run the decentralized gateway, attach an original node in any language, join an original Go hub, discovery, production checklist |
| [commands/licence-review.md](commands/licence-review.md) | `scripts/licence_review.py`: per-dependency licence review of every lockfile against the licence policy (R-017) |
| [commands/history-test.md](commands/history-test.md) | `scripts/history_test.py`: record every test run in `HistoryTest/` (description, commands, environment, results, logs, projects before and after, checksums) and verify the records |
| [commands/build-docs-bundle.md](commands/build-docs-bundle.md) | `scripts/build_docs_bundle.py`: builds `DOCUMENTATION.md`, every documentation page in one file |
| [commands/peer-agent.md](commands/peer-agent.md) | `scripts/peer-agent.mjs`: the legacy heartbeat agent for the web app's peer registry (moved from `p2p-ai-model-network/cli/`) |
| [commands/generate-env.md](commands/generate-env.md) | `deploy/generate_env.py`: random secrets for the Docker stacks in an owner-only `deploy/.env`, and the PostgreSQL password file |
| [../HistoryTest/README.md](../HistoryTest/README.md) | The test history archive: every test run of the project with its evidence, the rules for adding runs and how to verify them (`CLAUDE.md` Section 9). A development record, not a product feature |
| [commands/compose-smoke.md](commands/compose-smoke.md) | `scripts/compose-smoke.py`: end-to-end smoke test of the root compose stack (CI job `compose-smoke`) |
| [commands/proto-lint.md](commands/proto-lint.md) | `npm run lint` / `npm run breaking` in `protocol/control`: compile, lint and breaking-change check of `control.proto` with the pinned buf CLI |
| [commands/p2p-dev.md](commands/p2p-dev.md) | `p2p.py dev up\|down\|status`: Windows+Linux dev stack with one shared project store (NX-5) |
| [commands/p2p-docker-smoke.md](commands/p2p-docker-smoke.md) | Real Ollama + Go gateway + node (any of five languages, `--node-lang`) Docker integration test |
| [commands/node-entrypoint.md](commands/node-entrypoint.md) | `deploy/node-native-entrypoint.sh`: the node images' entrypoint and every `P2P_NODE_*` variable |
| [commands/probe-platform.md](commands/probe-platform.md) | `deploy/probe-platform.sh`: writes the node image's capability record v1 (OS, architecture, toolchains) |
| [commands/audit-traceability.md](commands/audit-traceability.md) | `scripts/audit_traceability.py`: check every path, symbol, test and HistoryTest run cited in the requirements matrix; report in [audits/traceability-audit-2026-12-12.md](audits/traceability-audit-2026-12-12.md) |
| [commands/check-required-tests.md](commands/check-required-tests.md) | `scripts/check_required_tests.py`: fail a run when a required test was skipped, not found or failed (skip gate) |
| [commands/test-status-schema.md](commands/test-status-schema.md) | `scripts/test_status_schema.py`: static check that all five nodes and the gateway name the same health/status fields |
| [commands/check-dockerfile-pins.md](commands/check-dockerfile-pins.md) | `scripts/check-dockerfile-pins.py`: fail on unpinned images and packages in any Dockerfile; move the OS package snapshot date |
| [../NEXT_TODO.md](../NEXT_TODO.md) | Canonical master engineering TODO, ordered test ladder, Docker profiles, release gates and evidence tracking |
| [files/gateway-conformance-cases.md](files/gateway-conformance-cases.md) | `P2P-AI-Gateways/conformance/cases.json`: fixture format, every key, how to add or remove a case |
| [files/federation-hub-members.md](files/federation-hub-members.md) | `GATEWAY_FEDERATION_HUB_MEMBERS_FILE`: token digests, members, approvals and the pseudonym key; every key, permissions, safe changes |
| [files/experience-store.md](files/experience-store.md) | `GATEWAY_WORKSPACE_DIR/experience/`: the experience store's own and foreign record files, every field, load checks, caps, who may delete what |
| [files/flow-file.md](files/flow-file.md) | The `P2P-AI.md` flow file in its four forms (Markdown + YAML or TOML header, `.p2p-ai/flow.yaml`, `.p2p-ai/flow.json`): every key, limits, refusals, who approves changes |
| [files/context-pool-files.md](files/context-pool-files.md) | `GATEWAY_WORKSPACE_DIR/context-pool/`: what the context pool writes, every field, load checks, who may change it |
| [files/mcp-toolkits.md](files/mcp-toolkits.md) | `deploy/toolkits/*.json`: the MCP toolkit registry, every key, access classes, how to add or change a toolkit |
| [files/autopilot-evals.md](files/autopilot-evals.md) | `deploy/autopilot_evals.py`: the Autopilot eval suite (10 small projects with failing tests), how a run is scored, how to add a task |
| [files/autopilot-approve-guard.md](files/autopilot-approve-guard.md) | The Auto-approve guard: protected paths and credential patterns Autopilot never approves on its own, why each is listed, how to change the list |
| [files/model-catalog.md](files/model-catalog.md) | `GATEWAY_MODEL_CATALOG_FILE`: model allow-list format, every key, how to change it safely |
| [files/gitleaks-config.md](files/gitleaks-config.md) | `.gitleaks.toml` allowlist: every entry, why, and how to change it |
| [files/licence-policy.md](files/licence-policy.md) | Licence policy for third-party packages: allowed, conditional, denied, review; how to accept an exception; open findings |
| [files/dependency-licences.md](files/dependency-licences.md) | Generated inventory of every third-party package and its licence (`scripts/licence_review.py`) |
| [files/licence-exceptions.txt](files/licence-exceptions.txt) | Accepted licence exceptions, one dated line each |
| [files/deploy-requirements.md](files/deploy-requirements.md) | `deploy/requirements/`: hash-pinned Python locks installed into the node and bridge images |
| [files/image-vulnerability-review.md](files/image-vulnerability-review.md) | Every HIGH/CRITICAL trivy finding in the release images: unfixed ones accepted with reasons, fixable ones with the planned fix; re-reviewed at every release |
| [files/os-package-pinning.md](files/os-package-pinning.md) | `deploy/apt-install-pinned.sh` and `ARG APT_SNAPSHOT`: OS packages from a dated archive snapshot; every package, why, and how to move the date |
| [files/web-dockerignore.md](files/web-dockerignore.md) | `P2P-AI-Web/TypeScript/.dockerignore`: what is kept out of the web image build context, and why |

## Root files

[README](../README.md) · [tutorial](../tutorial.md) · [dockers](../dockers.md) · [DOCUMENTATION](../DOCUMENTATION.md) · [STATUS](../STATUS.md) · [NEXT_TODO](../NEXT_TODO.md) · [BUILD](../BUILD.md) · [DEPLOYMENT](../DEPLOYMENT.md) · [CONTRIBUTING](../CONTRIBUTING.md) · [AI_INSTRUCTIONS](../AI_INSTRUCTIONS.md) · [CLAUDE](../CLAUDE.md)

## Per-project docs

Architecture decisions for the whole repository are in one file, [DECISIONS.md](DECISIONS.md) (merged from the two per-project copies on 2026-11-08). The sharded runtime's milestones are in `P2P-AI-Distributed/CPP/docs/ROADMAP.md`. Each project keeps `PROJECT_MEMORY`, `TODO`, `CHANGELOG`, `SECURITY-LOG`, `TEST_RESULTS` in its `docs/` (currently `P2P-AI-Distributed/CPP/docs/`; the old `p2p-ai-model-network/docs/` pages are kept in [history/p2p-ai-model-network/](history/p2p-ai-model-network/README.md)). Folder maps: [deploy/](../deploy/README.md), [protocol/](../protocol/README.md), [scripts/](../scripts/README.md). Threat model: `P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md`. Wire protocol: `P2P-AI-Distributed/CPP/protocol/protocol-v0.1.md`.

## Handoff order

`AI_INSTRUCTIONS.md` → `CLAUDE.md` → `STATUS.md` → traceability matrix → `NEXT_TODO.md` → per-project docs → source/tests.
