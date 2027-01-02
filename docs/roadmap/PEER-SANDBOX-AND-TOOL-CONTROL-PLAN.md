# Workspaces on peers, and control over where tools run

Requested by Pheonix on 2026-12-26 (sections A-2, A-3, and OpenSandbox from A-6). One plan for nexus-p2p-network and
nexus-engine. Ids: `PSB-n` (peer sandboxes) and `TRC-n` (tool route control). It carries out the mono-repo rows
`SBX-CLOUD-01..06` (U20, U35) and `MCP-ROUTE-01..05` (U21); section 5 says how they stand.

## 1. What people get

1. Ask a provider for a computer to work on: any image, a Compose project, or a virtual machine for kernel work. Files,
   commands, saved copies, and a web page to look at. No address or port of a provider is ever shown.
2. Before and during a prompt: see and choose whether tools run on the provider's machine, on your own, or on both.
3. Decide for each of your own MCP servers whether it runs in a container, in Bubblewrap or in a virtual machine.

It is not built around language models. A model is one more caller of the same API, so audits, deployments and whatever
comes later can use it too.

## 2. Decisions

| Id | Decision | Why |
|---|---|---|
| D1 | One broker holds the engine's socket. It has no network and checks the gateway's signature itself. | A broken node or gateway page must not become root on a provider (NIST AC-6). It was already there for compose tests |
| D2 | No internet in a workspace until there is an allow-listed way out (PSB-10). | A stranger with a provider's internet address is the provider's problem (CWE-441) |
| D3 | A preview is a signed request, not a tunnel to a port. | Nothing listens on the provider; each request can be refused |
| D4 | Every preview has an origin of its own, on a listener of its own. | A page in it can never act as the gateway or as another workspace (CWE-346) |
| D5 | Kernel work runs in QEMU without KVM, inside the same closed container. | It works on every provider and gives the guest no device of the host. Slow; PSB-13 is the fast way |
| D6 | `GATEWAY_SPACES` is a switch of its own, apart from `GATEWAY_EXEC`. | Lending workspaces to people must not let every model run commands on projects |
| D7 | The gateway decides where a tool runs. Screens only show it. | A badge that is not enforced is a false safety claim (CWE-451) |
| D8 | A container setting that cannot be met stops the MCP server. | No silent fall-back to the person's own computer (CWE-636) |

## 3. Rows

| Id | Item | Status | Evidence or what is left |
|---|---|---|---|
| PSB-1 | Workspaces of kind `container` in the broker: limits, no network, end time, freezing, clean-up after a restart | Done 2026-12-26 | [features/peer-spaces.md](../features/peer-spaces.md) section 8 |
| PSB-2 | Node passes signed workspace commands to the broker and advertises what is offered | Done 2026-12-26 | same |
| PSB-3 | Gateway API `/v1/spaces`: offers, open, exec, files, folders, archives, logs, pause, renew, close | Done 2026-12-26 | same |
| PSB-4 | Web preview with one origin per workspace and port, one-time tickets | Done 2026-12-26 | same |
| PSB-5 | Kind `compose`, with the allow-list of `compose_check` | Done 2026-12-26 | same |
| PSB-6 | Saved copies, and starting again from one | Done 2026-12-26 | same |
| PSB-7 | Several workspaces of one person joined on a closed network | Done 2026-12-26 | same |
| PSB-8 | Kind `vm`: run a command under a kernel of your own | Done 2026-12-26 | booted a built-in kernel, x86-64 |
| PSB-9 | Website pages, `setup.sh --spaces`, `--spaces-vm`, `--serve-spaces`, desktop options list | Done 2026-12-26 | the whole stack from `setup.sh`, and the page in a real browser |
| PSB-10 | Allow-listed way out for packages: through the egress proxy, per workspace, chosen by the owner and allowed by the provider | Built | `setup.sh --spaces-packages`, `"packages": true`; real-engine test `TestSpacePackages` (2027-01-02). The full setup and the website checkbox were not run against a live provider |
| PSB-11 | WebSockets and streamed answers in previews (live reload, notebooks) | Open | the `http` operation carries one whole answer today |
| PSB-12 | A terminal in the browser for a workspace | Open | after PSB-11; `exec` works today |
| PSB-13 | KVM for the kind `vm`, as a separate switch of the provider | Open | `/dev/kvm` is a device of the host: needs its own threat model |
| PSB-14 | arm64 virtual machines | Open | `vmrun` starts `qemu-system-x86_64` only |
| PSB-15 | Checks on a PC: Docker Desktop, Kata, previews in Safari, Firefox and Edge on Windows | Open | gVisor (all checks) and Firefox (previews) passed in the cloud on 2026-12-26; the rest needs machines the cloud does not have |
| PSB-16 | Workspaces as tools for models in agent runs (open, run, look at the page) | Built | toolkit `space`, `GATEWAY_SPACES_AGENTS=true`; tests `space_tools_test.go`. Not yet tried with a real model |
| PSB-17 | OpenSandbox-compatible routes, so its SDKs and MCP server work against a gateway | Open | mapping in section 4 |
| PSB-18 | Templates that people share through the community hub | Open | recipe = image, files and start command, signed; SBX-CLOUD-05 |
| PSB-19 | Rootless Podman for lending | Open | the broker speaks the Docker API and was never tried with Podman's |
| TRC-1 | Every tool has a place (`provider`, `mine`, `member`, `gateway`, `service`) and it is shown in toolkits and events | Done 2026-12-26 | [features/tool-places.md](../features/tool-places.md) section 8 |
| TRC-2 | A run uses only the places its owner chose; refusal at the gateway, helper runs included | Done 2026-12-26 | same |
| TRC-3 | Change the places while a run works; switches on the website's runs page | Done 2026-12-26 | same |
| TRC-4 | Your own MCP servers in Docker, Podman, Bubblewrap or a VM runtime, set in NEXUS Desktop, enforced by the MCP gateway | Done 2026-12-26 | nexus-engine `docs/features/contained-mcp-servers.md` |
| TRC-5 | Badge for where a tool runs, and a limit per chat, in the Develop chats of NEXUS Desktop. Its Chat page has no tools | Done 2026-12-26 | nexus-engine `docs/features/develop-tab.md`; not tried on Windows or macOS |
| TRC-6 | Tools and the switches of TRC-3 on the website's chat page | Done 2026-12-26 | [features/tool-places.md](../features/tool-places.md) section 2; tested against a pretend gateway |
| TRC-7 | A small connector program, for sharing tools without NEXUS Desktop | Open | the connector is `tool_share_connector.rs` today |
| TRC-8 | A wall on other members' tools: refuse a share that does not run contained | Open | the wall is the other person's own claim; the choice can still be offered |
| TRC-9 | Contained MCP servers on Windows and macOS | Open | paths are translated and tested; never run there |

## 4. What was studied

| Project | Licence (checked 2026-12-26) | What we took | What we did differently |
|---|---|---|---|
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox), commit `583808247` | Apache-2.0 | Ideas only, no code: a small set of operations (create, exec, files, pause, resume, renew, snapshot, delete), an end time that has to be renewed, a policy for the way out next to the sandbox, a command service apart from the life cycle | Its server controls the engine itself and gives back addresses of sandboxes. Ours reaches a stranger's computer that opens no port, so every operation is signed and nothing has an address |
| Replit, Vercel (named by Pheonix as the example) | closed products | Preview beside the files; a preview address of its own for each deployment | No public address: a preview belongs to the key that opened it |
| [Kata Containers](https://github.com/kata-containers/kata-containers), [gVisor](https://github.com/google/gvisor), [libkrun](https://github.com/containers/libkrun) | Apache-2.0 | Used as they are, when the provider or the person installed them | |

How OpenSandbox's operations map to ours, for PSB-17: `POST /sandboxes` to `POST /v1/spaces`; `/pause`, `/resume` and
`renew-expiration` to the actions of the same name; `endpoints/{port}` to `preview`; `execd` `/command` to `exec`;
`/files/upload` and `/files/download` to `file`; `/directories` to `files`. Not possible today: its network policy
(PSB-10), code contexts (a kernel for notebooks) and file watching.

## 5. The earlier rows

`sandbox_lifecycle.go`, `sandbox_backend_adapters.go`, `sandbox_compose.go` and `sandbox_ecosphere.go` (pull requests 775,
776, 800, 801, 812) hold checks and in-memory models. No route uses them to start anything, so nobody could get a sandbox
through them. The work above is what runs. The files stay for now because `deploy_preview.go` and the audit receipts use
parts of them.

| Mono-repo row | State with this plan |
|---|---|
| SBX-CLOUD-01, 02, 04 | done by PSB-1 to PSB-5 and PSB-9 |
| SBX-CLOUD-03 | HTTP done by PSB-4; WebSockets are PSB-11 |
| SBX-CLOUD-05 | open: PSB-18 |
| SBX-CLOUD-06 | the operations are done by PSB-3 and PSB-6; the way out is PSB-10, compatible routes are PSB-17 |
| MCP-ROUTE-01, 03, 05 | done on the website for agent runs (TRC-1 to TRC-3) and in its chat (TRC-6), and in the Develop chats of NEXUS Desktop (TRC-5) |
| MCP-ROUTE-02 | done by TRC-4 on Linux; Windows and macOS are TRC-9 |
| MCP-ROUTE-04 | the allow-list was there already (tool shares, MCP gateway); places add to it (TRC-2) |

## 6. Next

PSB-10 first: without packages from the internet most projects need an uploaded folder. Then PSB-16, so models use the same
workspaces as people, then PSB-11 and TRC-6.
