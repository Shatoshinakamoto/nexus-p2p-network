# Audit any project (`POST /v1/audits/plan`, offline lab)

Requested by Pheonix, 2026-12-26 (roadmap rows AUDIT-SEC-10 to 12). Experimental.

## 1. Overview

You own a project and want to know how to check its security. The project can be a web app, a smart contract, a chip
design or a Linux kernel patch. Send its file names, or name a project you can read, and the gateway answers with a plan:

- which of 51 kinds of project it is, and the files that show it;
- which checks fit, what each finds and its licence;
- where each check can run: `lab` (this network's no-network lab, `POST /v1/labs`) or `own-computer`
  (`nexus-audit` from nexus-engine, which also has container and virtual machine runs);
- the questions no scanner answers, for you or a model to answer by reading.

The offline lab uses the same knowledge: it now gives a first result for contracts, drivers, firmware, hardware, mobile and
infrastructure code, and lists the open questions in `report.md`.

| Group | Kinds of project | Strongest isolation asked for |
|---|---|---|
| language | C and C++; Rust; Go; Python; JavaScript and TypeScript; Java and Kotlin; .NET; PHP; Ruby; Shell scripts; Swift and Objective-C; Elixir and Erlang; Haskell and OCaml; Lua and Perl | process |
| web | Web front end; Web back end; HTTP, GraphQL and RPC interfaces; Browser extension | process |
| ai | AI agents and MCP servers; Machine learning and model files | process |
| application | Command-line program; Desktop application; Game | process |
| mobile | Android application; iOS application; Flutter and React Native | process |
| blockchain | Smart contract | container |
| data | Database schema and migrations | process |
| security | Cryptography | process |
| native | Compilers, parsers and file formats; WebAssembly; GPU and high-performance computing | process |
| infrastructure | Container image; Kubernetes and Helm; Terraform, Ansible and cloud templates; Build and release pipeline | process |
| system | Operating system and packages | process |
| network | Network service or protocol; Firewall, router and VPN configuration | process |
| kernel | Linux kernel source tree; Linux kernel patch or patch series; Kernel module or driver; eBPF program; Windows driver; Boot loader and UEFI; Hypervisor and emulator | vm |
| embedded | Embedded firmware source; Firmware image and binaries; FPGA and chip design; Industrial control; Robotics | container |

## 2. How it works

```mermaid
flowchart LR
  U[Your file names or project] --> G[Gateway: POST /v1/audits/plan]
  C[(Audit catalogue)] --> G
  G --> P[Plan: kinds, checks, questions]
  P -->|where: lab| L[POST /v1/labs: reads your files, no network]
  P -->|where: own-computer| N[nexus-audit on your computer]
  C --> L
  C --> N
```

- `P2P-AI-Nodes/Go/auditplan` holds the [catalogue](../files/audit-playbooks-catalog.md), the recogniser and the planner.
  The gateway and the lab use this one copy; nexus-engine carries the same file, pinned by the same SHA-256.
- With only file names, kinds that show in a file's text (a web service, an agent, a kernel patch) can be missed; the plan
  says so. With `project_id` the gateway reads up to 400 files of the project, 256 KiB each at most.
- The lab adds the catalogue's 63 line rules to its own. One line is reported once for each CWE.

## 3. How it is secure

| Threat | Control |
|---|---|
| Auditing something that is not yours | `authorization.statement` is required, as for a lab; no field can hold an address (CWE-918, NIST CA-8) |
| Reading a stranger's project | same answer for "not yours" and "does not exist" (CWE-639, OWASP API1) |
| A plan that starts something | it starts nothing and sends nothing to a peer. Checks that run the project's code are marked `needs_approval` and are never given to the network (NIST AC-6) |
| A command hidden in the project | commands come only from the reviewed catalogue, never from the project (CWE-78, NIST CM-7) |
| Huge or hostile lists | 20,000 names of 512 bytes, no `..`, no control characters; 400 files read; linear-time patterns (CWE-20, CWE-22, CWE-400, CWE-1333) |
| A changed catalogue | the digest is checked at first use; a mismatch stops planning and the lab (NIST SI-7) |
| Keys in a report | findings about keys lose their text in all three report files (CWE-532) |

The route is 404 until the operator turns on `GATEWAY_OFFLINE_LAB` (NIST CM-7).

## 4. How to use it

```bash
# Names only: nothing of the content leaves your computer.
git ls-files | jq -R . | jq -s '{files: ., depth: "standard", authorization: {statement: "own_code"}}' |
  curl -s https://gateway.example/v1/audits/plan -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d @-

# A project on the gateway. The answer holds lab_request, the ready body for POST /v1/labs (up to 256 files).
curl -s https://gateway.example/v1/audits/plan -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"project_id":"PROJECT","authorization":{"statement":"own_code"}}'

# Everything the lab cannot do, on your own computer, isolated:
nexus-audit check . --own "This is my own project" --out ../audit
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `files` | list of 1 to 20,000 relative names | none | your file list; or use `project_id` |
| `project_id` | string | none | a project you can read |
| `depth` | `quick`, `standard`, `deep` | `standard` | how many checks |
| `authorization.statement` | `own_code`, `authorized` | required | why you may audit it |

## 5. Dependencies

Go standard library only. No package was added (2026-12-26), so there is nothing new to check for CVEs. The tools a plan
names are separate programs that you install yourself; their licences are in the
[catalogue page](../files/audit-playbooks-catalog.md).

## 6. Limitations and known risks

- Line rules point at places to check. They prove nothing, and a quiet report is not proof of safety.
- The network never builds or runs a stranger's kernel, contract or build script. That happens on the owner's computer.
- Shell, batch, PowerShell, PHP and Perl files, and files without an extension (`Makefile`, `Kconfig`), cannot be uploaded to
  a gateway, so the lab does not see them. `nexus-audit` does.
- The gateway cannot know whether the statement is true; it records it for a lab.

## 7. Troubleshooting

| You see | Reason | What to do |
|---|---|---|
| 404 `not_found` | labs are off, or the project is not yours to read | `GATEWAY_OFFLINE_LAB=on` with `GATEWAY_EXEC`; check the project's members |
| 400 `audit_field_not_allowed` | a field the route does not take | send only the fields above |
| 400 `files[N] must be a relative path` | an absolute path, `..` or a control character | list names from the project's root |
| A kind is missing | only names were read | use `project_id`, or `nexus-audit profile .` |
| No `lab_request` | more than 256 files | run `nexus-audit`, or send the part you want to check |

## 8. Test evidence

[gateway suite](../../HistoryTest/runs/2026-12-26_141041Z_gateway_03850ed/RUN.md), [node suite and offline lab](../../HistoryTest/runs/2026-12-26_141049Z_node-go_03850ed/RUN.md), [code, secret and vulnerability scans](../../HistoryTest/runs/2026-12-26_141050Z_security-scan_03850ed/RUN.md).
