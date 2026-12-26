# Gateway tool executor: compose files are read in a confined process

Built 2026-12-26 for requirement R-023, decision [ADR-064](../DECISIONS.md). Off by default:
`GATEWAY_EXEC_GATEWAY=readonly` turns it on. Code: `P2P-AI-Gateways/Go/internal/toolexec/`,
`internal/gateway/tool_executor.go`. The earlier plan is [gateway-tool-executor-design.md](gateway-tool-executor-design.md).

## 1. Overview

The tools `compose_check` and `compose_up_test` read compose files that a stranger or a model wrote. They use a YAML
library, the only third-party parser in these tools. A fault in it would run inside the gateway, next to its keys. With
this setting the gateway starts a second, short-lived process that has no files, no network and no other programs,
and lets that process read the YAML. It returns plain JSON. The rules that decide what is allowed in a compose file still
run in the gateway, on that JSON, unchanged.

## 2. How it works

```mermaid
sequenceDiagram
  participant G as Gateway
  participant C as Child (same program, argument gateway-tool-executor)
  G->>C: start with an empty environment and three pipes
  C->>C: limits, no_new_privs, system call allow-list
  G->>C: {"tool":"compose_decode","args":...}
  C->>C: YAML to plain JSON
  C-->>G: one JSON answer, at most 2 MiB
  C->>C: exit
  G->>G: compose policy on the JSON
```

* A job names a built-in tool and its data, never a program, an argument or a path.
* At start-up the gateway starts one child that tries to open a file, open a socket, start a program, signal the gateway
  and map executable memory. If any of that works, or the child does not start, **the gateway does not start**.
* A call takes about 3 ms more than reading in the gateway.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A parser fault runs code in the gateway | Separate process per job; a system call allow-list without open, socket, exec, fork or executable memory; `no_new_privs` | CWE-693, CWE-250, NIST SC-39, AC-6 |
| The child reads the gateway's secrets | Empty environment, no file access, not readable by other processes, no core dump | CWE-526, CWE-200 |
| A hostile file uses up the machine | 512 MiB of memory (1 GiB in race-detector test builds), 10 s of CPU time, 10 s in all, 32 open files, no file writes, 2 MiB in and out, 4 children at a time, 2 processors per child | CWE-400, CWE-770, NIST SC-5 |
| The child lies about the file | Its answer counts as untrusted; the policy checks it like any other compose document | CWE-20 |
| The confinement is missing on a system | The gateway refuses to start; a failed call is an error and never runs in the gateway instead | CWE-636 |
| Another process sends jobs | There is no socket. Only the parent holds the pipes | CWE-862 |
| Error texts leak content | Fixed error texts; the log never holds the file | CWE-209, CWE-532 |

This is one process boundary on one kernel. A fault in the kernel's own system call code could still be used. It does not
by itself make the gateway compliant with a standard.

## 4. How to use it

```bash
export GATEWAY_EXEC_GATEWAY=readonly
```

| Setting | Type | Default | Allowed | Effect |
|---|---|---|---|---|
| `GATEWAY_EXEC_GATEWAY` | enum | `off` | `off`, `readonly` | `readonly`: compose files are read in the confined process. Linux on amd64 or arm64 only. **Recommended** where strangers or agents may send compose files |

It is not the same as `GATEWAY_EXEC`, which lets users run jobs in the sandboxes of nodes.

## 5. Dependencies

None new. `golang.org/x/sys` (system call numbers) was already in `go.mod`.

## 6. Limitations and known risks

* Windows, macOS and other processors: the gateway refuses to start with `readonly`.
* One tool uses it. The design's later slices (project tools on copied files, tools with write access) are not built;
  they need files, which this process cannot open on purpose. They run in the sandboxes of nodes today.
* A container runtime that forbids `seccomp` inside the container makes the start-up test fail.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `tool executor (GATEWAY_EXEC_GATEWAY): the confined tool process does not work on this system` | Not Linux on amd64 or arm64, or the container forbids `seccomp`. Set it to `off` or change the platform |
| `the tool executor is busy` | Four files are being read. Try again |
| `the tool ran longer than the tool executor allows` | The file took more than 10 s. It is refused |

## 8. Test evidence

`toolexec_test.go` runs hostile tools inside the child (read, write, connect, start a program, 2 GiB of memory, an endless
loop, too much output, a crash, new threads); `tool_executor_test.go` checks that both ways of reading give the same
result ([run](../../HistoryTest/runs/2026-12-26_135844Z_gateway_2b10267/RUN.md)). The full suite before it
([run](../../HistoryTest/runs/2026-12-26_134557Z_gateway_bec0678/RUN.md)) found that a gateway built with cgo could lose a
call when the child needed a new thread; that is fixed and has a test.
