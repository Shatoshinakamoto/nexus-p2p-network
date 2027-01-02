# Workspaces on a provider's machine ("spaces")

Status: **built 2026-12-26**, off by default on every side. Requested by Pheonix on 2026-12-26 (section A-2: "what if end
users could request peers / providers for said docker environments"). Plan and rows:
[roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md](../roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md) (PSB-1..PSB-19).

Code: `P2P-AI-Nodes/Go/internal/composebroker/{space,space_ops,space_vm,engine_space}.go` and
`P2P-AI-Nodes/Go/cmd/p2pcompose/{spaces,relay}.go` (provider), `P2P-AI-Nodes/Go/internal/node/space_client.go` (node),
`P2P-AI-Gateways/Go/internal/gateway/{spaces,spaces_preview}.go` (gateway), `deploy/vm/` (virtual-machine image),
`P2P-AI-Web/TypeScript/src/app/app/workspaces/` (website).

## 1. Overview

A person or a program with an API key asks the gateway for a workspace. A provider who offers workspaces runs it. The
owner runs commands, keeps files, and looks at the web page a program in it serves, in their own browser. It is not tied
to language models: any image, any language, any Compose project.

| Kind | What it is | Use it for |
|---|---|---|
| `container` | one image of an allowed registry, or a saved copy of an earlier workspace | a project in one language |
| `compose` | a Compose document, made safe by the same allow-list as `compose_check` | an app with a database and a cache |
| `vm` | the provider's own image with a compiler and QEMU; a command can run under a Linux kernel of your choice | kernel patches, modules, drivers |

A workspace has **no internet and no way into the provider's network**. What a project needs (packages, for example) comes
with the image or is uploaded. See section 6.

## 2. How it works

```mermaid
flowchart LR
  P[person or program] -- "HTTPS, API key" --> G[gateway]
  B[browser] -- "preview address, one-time ticket" --> G
  N[provider's node] -- "outgoing connection" --> G
  G -- "signed space_open, space_op" --> N
  N -- "Unix socket, envelope unchanged" --> K[p2pcompose broker<br/>no network]
  K -- "engine socket" --> S[(workspace<br/>containers)]
```

1. The gateway picks an approved node that offers workspaces, serves this caller and has room, and answers at once with
   state `starting`. A snapshot, or a workspace to `join`, decides the provider instead.
2. Every call becomes a command signed by the gateway (Ed25519). The node passes it on unchanged. The broker, the only
   program with the engine's socket, checks the signature itself.
3. The broker creates the containers. Its own labels on them let a restarted broker find them again.
4. A preview is a request like every other: the preview listener turns it into a signed `http` operation, and a small
   relay program next to the workspace asks the program inside. The provider opens no port.
   gVisor and Kata bring a network stack of their own, so there the broker puts its program into the workspace's main
   container and writes the neighbours' names into `/etc/hosts` (`internal/composebroker/space_names.go`).
5. A workspace nobody uses is frozen, and wakes with the next command. It is removed when its time is up.

### Limits

| What | Default | Set by |
|---|---|---|
| Open workspaces per key | 2 | `GATEWAY_SPACES_PER_KEY` |
| Workspaces, memory, CPUs, disk of one provider together | 0 (off), 4096 MB, 4, 10240 MB | `P2P_COMPOSE_SPACES*` |
| Longest life, longest unused time | 24 h, 1 h | `P2P_COMPOSE_SPACES_MAX_TTL_S`, `_MAX_IDLE_S` |
| Saved copies and their life | 4, 7 days | `P2P_COMPOSE_SPACES_SNAPSHOTS`, `_SNAPSHOT_DAYS` |
| One foreground command | 30 min | fixed; use `background` for a server |
| One upload | 2 GiB | fixed, and the workspace's disk |
| Previewed ports of a workspace | 16 | fixed |
| One preview request, one answer | 1 MiB, 8 MiB | fixed |

## 3. How it is secure

Assets: the provider's computer, files and home network; other people's workspaces; the gateway's API and keys. Assume
that everything in a workspace is hostile, and that a provider may lie.

| Threat | Control |
|---|---|
| A program breaks out to the provider's computer (CWE-250, CWE-269) | no capabilities, no new privileges, the engine's default seccomp profile, limits for memory, CPU and processes, an ordinary user (kinds `container` and `vm`), no host path, device, host namespace or published port. A provider can demand gVisor or a VM runtime with `P2P_COMPOSE_SPACES_ISOLATION` (CIS Docker 4.1, 5.x; NIST SC-39) |
| It reaches the home network or the internet | network `none`; joined and Compose workspaces share a private network without a gateway or a host address (NIST SC-7) |
| It gets the engine's socket | only the broker has it, and the broker has no network. No workspace can mount it (CWE-668) |
| Someone else sends commands to a provider | every command is signed for this gateway, node and time; the broker verifies it (CWE-345, CWE-294) |
| Someone else's workspace is read or changed | the owner is the authenticated key, never a field; another person's workspace answers 404 like a missing one (CWE-639, CWE-204, OWASP API1) |
| A previewed page attacks the gateway or another workspace (CWE-79, CWE-346, CWE-352) | a listener and an origin of their own; one host name per workspace and port; a ticket that works once, for a minute; a host-only HttpOnly cookie that never reaches the workspace; requests made by other sites are refused |
| A preview address leaks | the ticket is spent on first use (CWE-598); the cookie is bound to one workspace and port and ends with it |
| The provider's address becomes known | no answer holds it; the node connects out |
| It fills the disk or never ends (CWE-400, CWE-770) | budgets checked before the start, a watchdog that measures real disk use, an end time, freezing |
| A broken guest kernel (kind `vm`) | QEMU runs as an ordinary user inside the container, without `/dev/kvm`, network or devices; kernel parameters come from an allow-list (CWE-88) |
| Secrets in logs (CWE-532) | who opened and closed which workspace is logged (NIST AU-2); commands, files and output never are |

**What a provider can see:** everything in a workspace on their machine. Do not put secrets there. The website says so.

## 4. How to use it

### Lend workspaces

```bash
cd deploy/volunteer
./setup.sh --spaces 2                                  # own gateway and node; every key of this gateway may use them
./setup.sh --spaces 2 --spaces-vm                      # also virtual machines for kernel work
./setup.sh --role node --gateway-url … --token-file … --spaces 2     # lend them through somebody else's gateway
./setup.sh --role gateway --serve-nodes --serve-spaces               # a gateway that hands out other people's
```

Settings: [configuration/volunteer-compose.md](../configuration/volunteer-compose.md) ("Workspaces overlay") and
[configuration/gateway-compose.md](../configuration/gateway-compose.md) (`GATEWAY_SPACES*`).

### Package installs (off by default)

```bash
cd deploy/volunteer
./setup.sh --spaces 2 --spaces-packages
```

A workspace has no internet. With this switch, an owner who ticks "Let it install packages" (API: `"packages": true`) gets
a workspace whose private network also holds one proxy. `pip`, `npm`, `go`, `cargo`, `apt` and `apk` find it through the
usual `HTTP_PROXY` and `HTTPS_PROXY` variables. It reaches the registries on the list in
[files/spaces-packages-allowlist.md](../files/spaces-packages-allowlist.md) and nothing else.

- Only a single container of its own: not a virtual machine, not a Compose project, and not joined with another workspace.
- The downloads leave from the provider's internet address. That is why the provider has its own switch.
- A `https` connection is a tunnel: the proxy sees the registry's name, not what is sent. A stranger could upload to a
  listed registry with a token of their own.
- All workspaces of one provider share the proxy's limits (requests, megabytes per day, connections).
- If the proxy's container is recreated, open workspaces lose it: close them and start again.
- BusyBox `wget` cannot use a proxy for `https`; use the package tool or `curl`.
- Agent runs cannot ask for it (`space_open` has no such argument).

### Workspaces for models in agent runs

Set `GATEWAY_SPACES_AGENTS=true` (with `GATEWAY_SPACES` at `admin` or `all`). An agent run may then ask for the toolkit
`space`:

| Tool | Does | Approval per call |
|---|---|---|
| `space_open` | a new container from a registry image, removed after an hour unless asked otherwise (4 hours at most) | yes |
| `space_write` | writes a text file (256 KB at most) | yes |
| `space_exec` | runs a command line; `background` keeps a server running | yes |
| `space_read` | the first 32 KB of a file | no |
| `space_page` | GET on a port of the workspace | no |
| `space_close` | removes it | yes |

The workspace belongs to the run's owner, who sees it on the Workspaces page. A run reaches only the workspaces it opened,
has no internet there, and cannot start Compose projects or virtual machines. The tools count as the place "provider"
([tool-places.md](tool-places.md)). Not yet tried with a real model.

### Lend them to strangers: gVisor

[gVisor](https://gvisor.dev/docs/user_guide/install/) (Apache-2.0) puts a second kernel, written in Go, between a workspace and
the provider's kernel. On a Linux provider with Docker, after installing `runsc` as its page describes:

```bash
sudo runsc install -- --overlay2=none      # registers the runtime "runsc" in /etc/docker/daemon.json
sudo systemctl reload docker
echo 'P2P_COMPOSE_SPACES_ISOLATION=gvisor' >> deploy/volunteer/.env     # then run setup.sh again
```

`--overlay2=none` matters: by default gVisor keeps written files where a saved copy does not see them. Without it the
broker offers no saved copies (reason `snapshot`) instead of copies that lost their files. Changing the runtime list needs
administrator rights once; the broker itself never does. Docker Desktop has no supported way to add a runtime.

### Use one

On the website: **Workspaces**. With the API (all routes: [api/gateway.md](../api/gateway.md)):

```bash
api() { curl -sS --cacert tls/ca/ca.pem -H "Authorization: Bearer $P2P_API_KEY" "$@"; }
G=https://127.0.0.1:8080/v1/spaces
api $G/offers
api $G -d '{"kind":"container","image":"node:22-alpine","title":"my site"}'         # answers with "id": "sp_…"
api $G/$ID                                                                           # wait for "state": "open"
tar czf - -C my-project . | api -X PUT --data-binary @- "$G/$ID/archive?path=&format=tar.gz"
api $G/$ID/exec -d '{"command":"node --test"}'
api $G/$ID/exec -d '{"command":"node server.js","background":"web"}'
api $G/$ID/preview -d '{"port":3000}'                                                # open "url" in a browser
api $G/$ID/snapshot -d '{"title":"works"}'
api -X DELETE $G/$ID
```

Try a kernel you built in `/workspace/linux` (kind `vm`; the program is `deploy/vm/vmrun`):

```bash
api $G/$ID/exec -d '{"command":"uname -r; dmesg | tail","vm":{"kernel":"linux/arch/x86/boot/bzImage"},"timeout_s":120}'
```

The answer's `vm.result` is `exit`, `panic`, `timeout` or `no_boot`; the whole console is in `.space/console.log`.

### For other parts of this project

Security audits and other features build on this API instead of starting containers themselves. The contract: open with
`private: true` or `join`, upload with `archive`, run with `exec`, read results with `file`, close with `DELETE`.

## 5. Dependencies

Go standard library only. The engine is Docker 26.0 or later (CVE-2024-29018 is why). The VM image is built from Alpine
packages (QEMU, a compiler, a Linux kernel), pinned by the digest of its base image in `deploy/vm/Dockerfile`. No npm
package was added to the website.

## 6. Limitations and known risks

- **No internet in a workspace.** `npm install` or `pip install` cannot fetch anything. Use an image that holds the
  packages, or upload them. An allow-listed way out is row PSB-10.
- **A container shares the provider's kernel.** A bug in that kernel can let a program out. Providers who lend to
  strangers should install gVisor and set `P2P_COMPOSE_SPACES_ISOLATION=gvisor` (section 4). Kata Containers (`vm`) was
  not tried with this code yet (PSB-15).
- **Under gVisor** a command that takes all memory or processes ends the whole workspace, not only itself. The broker
  starts it again with its files; programs in the background are gone. A Compose project whose main service has a
  read-only root shows no preview.
- **Kind `vm` is slow** because it uses no hardware help: a machine starts in about 3 s here, but heavy work in it is many
  times slower than outside. Building the kernel happens outside the machine, at normal speed. x86-64 only (PSB-13, PSB-14).
- **Previews carry ordinary requests, no WebSockets** (PSB-11). Live reload of a development server does not work.
- `http://….localhost` works in Chrome, Edge and Firefox. Safari may need an entry in its hosts file; not tried.
- Podman cannot lend workspaces yet (`--docker-tests` is Docker-only).
- Only the Go gateway and the Go node have it. A workspace lives on one provider: if that machine is off, it is gone until
  the machine is back.

## 7. Troubleshooting

| What you see | Why, and what to do |
|---|---|
| 404 `spaces_off` | The gateway has `GATEWAY_SPACES=off`. |
| 403 `spaces_not_allowed` | `GATEWAY_SPACES=admin` and this is not an admin key. |
| 409 `space_unavailable` | No provider with room serves this key. Compare your request with `GET /v1/spaces/offers`. |
| 429 `space_limit` | Close a workspace first, or raise `GATEWAY_SPACES_PER_KEY`. |
| state `failed`, `pull_failed` | The image name is wrong, its registry is not allowed, or it is larger than the provider takes. |
| 422, "cannot keep saved copies" | The provider's gVisor is registered without `--overlay2=none`. Download the files with `archive`. |
| 409 `preview_off` | The gateway has no preview address (`GATEWAY_SPACES_PREVIEW_LISTEN`, `_ORIGIN`). |
| The preview says nothing answers on the port | The program must listen on the port you gave. Start it with `background`. |
| 410 `space_ended` | Its time was up, or its disk was full. Save a copy earlier, or renew it. |
| 503 `provider_offline` | The provider's node is not connected at the moment. |

## 8. Test evidence

| Run | What it showed |
|---|---|
| [2026-12-26_135400Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_135400Z_spaces_34ba26e/RUN.md) | Cloud, real Docker engine: 30 of 30 checks end to end, a kernel booted in a virtual machine and the website's page in Chromium |
| [2026-12-26_135510Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_135510Z_spaces_34ba26e/RUN.md) | Cloud: broker tests with a real engine, node and `p2pcompose` tests |
| [2026-12-26_135607Z_gateway_34ba26e](../../HistoryTest/runs/2026-12-26_135607Z_gateway_34ba26e/RUN.md) | Cloud: the gateway's full test suite |
| [2026-12-26_135431Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_135431Z_spaces_34ba26e/RUN.md) | Cloud: the website's unit tests |
| [2026-12-26_140918Z_spaces_34ba26e](../../HistoryTest/runs/2026-12-26_140918Z_spaces_34ba26e/RUN.md) | Cloud: static analysis and Dockerfile pins |
| [2026-12-26_160027Z_spaces_4726138](../../HistoryTest/runs/2026-12-26_160027Z_spaces_4726138/RUN.md) | Cloud: 29 of 29 end-to-end checks with every workspace under gVisor |
| [2026-12-26_160102Z_spaces_4726138](../../HistoryTest/runs/2026-12-26_160102Z_spaces_4726138/RUN.md) | Cloud: the engine tests of workspaces under gVisor |
| [2026-12-26_160238Z_spaces_4726138](../../HistoryTest/runs/2026-12-26_160238Z_spaces_4726138/RUN.md) | Cloud: broker, node and `p2pcompose` tests after the gVisor change, plain containers |
| [2026-12-26_160645Z_gateway_4726138](../../HistoryTest/runs/2026-12-26_160645Z_gateway_4726138/RUN.md) | Cloud: the gateway's full test suite after the gVisor change |

By hand on 2026-12-26, not archived: `setup.sh --node-role tools --linux off --spaces 2 --spaces-vm` as a whole stack over TLS, a
workspace with a preview, and a command in a virtual machine.
