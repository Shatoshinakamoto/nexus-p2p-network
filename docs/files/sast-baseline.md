# `.sast-baseline.json` - reviewed SAST findings

## What it is
The list of high-severity static-analysis findings that were reviewed and accepted, and of the places a scanner could not
check. `scripts/sast_gate.py`
([commands/sast-gate.md](../commands/sast-gate.md)) reads it in the CI job `sast`; a high finding not in it fails the
job. It lives at the repository root. Nothing at run time reads it.

## Format
JSON: `{"about": "...", "entries": [ ... ]}`. Each entry:

| Field | Meaning |
|---|---|
| `tool` | `bandit`, `gosec` or `semgrep` |
| `rule` | the scanner's rule id (`G703`, `B602`, `go.lang.security.audit...`), or `not-checked:<kind>[:<rule id>]` for a place that Semgrep could not check ([commands/sast-gate.md](../commands/sast-gate.md#a-scan-must-be-complete)) |
| `file` | path from the repository root, forward slashes |
| `line_sha256` | first 16 hex of the SHA-256 of the flagged line, spaces trimmed. A `not-checked` entry concerns the whole file and has the hash of an empty line, `e3b0c44298fc1c14`. Two findings of one rule on equal lines of one file share one entry; its reason names both places. |
| `line_at_review` or `line` | the line number at review time (information only; not matched). `baseline` prints it as `line`. |
| `reason` | why the finding is accepted: the control that makes it safe, or why it is a false positive |
| `reviewed_by` | the task or thread that reviewed it (never a person's name) |
| `date` | review date, YYYY-MM-DD |

Example:
```
{"tool": "gosec", "rule": "G123", "file": "P2P-AI-Nodes/Go/internal/node/httpc.go", "line_sha256": "67efe542b0460488",
 "line_at_review": 80, "reason": "VerifyPeerCertificate adds a SHA-256 leaf pin on top of normal chain and host-name
 verification ...", "reviewed_by": "Close enterprise-release gaps thread (SAST review 2026-11-12)", "date": "2026-11-12"}
```

## Entries
The first 58 entries were added 2026-11-12 by the enterprise-release thread (requested by Pheonix: "SAST in the pipeline"). Each
group was reviewed against the code; the reason in every entry says what makes it safe.

| Group | Count | Why accepted |
|---|---|---|
| gosec G115 (integer conversion) | 24 | Lengths and counts already capped far below the target type (ids up to 64 bytes, nonces, plan stages), Unix times checked positive and ordered, ports checked 1-65535, sandbox limits parsed with ranges, clamped floats. |
| gosec G703 (path from tainted input) | 20 | Paths built from ids the store assigned and looked up itself (32-hex project ids, attachment and workspace ids) or from operator configuration (socket path, key file), under the service's own data folder. |
| gosec G704 (request to a tainted URL) | 2 | Gateway to a registered node (validated URL, private addresses refused by default, CWE-918); the egress proxy, whose job is to fetch public pages after resolving and refusing private addresses. |
| gosec G123 (VerifyPeerCertificate) | 2 | An extra SHA-256 leaf pin on top of chain and host-name verification; `InsecureSkipVerify` stays false. |
| gosec G122 (walk then read) | 2 | Inside the node's own workspace. Search now skips non-regular files and zip export skips symlinks; residual TOCTOU accepted (SECURITY-LOG 2026-11-12). |
| Semgrep dangerous-exec-command | 5 | Fixed argv, no shell: GPU tools with a 5 s limit, the Node.js tool host, and the sandbox runner, whose purpose is to run gateway-signed jobs in a locked-down container. |
| Semgrep missing-unlock-before-return | 1 | False positive: the function takes no lock. |
| Semgrep python36-compatibility | 2 | Not a security rule; the scripts need Python 3.9+. |

Later additions are listed by date (the file itself has every entry with its reason):

| Date | Added by | Entries | Why accepted |
|---|---|---|---|
| 2026-12-18 | CI SAST audit 2026-12-18 | gosec x56, Semgrep x50, Bandit x1 | Added with commit `00a1af84a`. The largest groups: Semgrep dangerous-exec-command (fixed program, argument list, no shell), gosec G703 (operator's path or an id the store checked) and G115 (value capped before the conversion). |
| 2026-12-21 | Plan network benchmark scoring thread (NBS-16/17) | gosec G703 x4, `P2P-AI-Nodes/Go/cmd/p2pbench/main.go` (`readKey`, `readAdvertKey`) | The paths are the operator's own `--key-file` / `--advert-key` flags on the operator's host, not network input; the file must be regular, not a link, owner-only, and is read with a 1-4 KiB cap. |
| 2026-12-21 | same | Semgrep dangerous-exec-command x1, `P2P-AI-Nodes/Go/internal/benchprov/provider.go` (`runRunner`) | Runs the operator's own runner (absolute path from the command line), fixed argv, no shell; gateway lease values reach it only as pattern-checked `NEXUS_BENCH_*` variables. The gosec G115 in `disk_unix.go` found in the same review was fixed (bounded arithmetic), not baselined. |
| 2026-12-22 | Build NXDB shared robot body rows thread (reviewing code of other threads that was already on main) | gosec G703 x6, `cmd/p2pbench/main.go` (`vault-open`) and `cmd/p2pshare/main.go` | Paths are the operator's own flags or environment on the operator's host, or the verified manifest CID; regular-file, size, owner-only and `O_EXCL` checks stand in front of them. |
| 2026-12-22 | same | gosec G115 x9, `sharestore/sharestore.go` and `internal/reach/relayallow.go` | Lengths checked against the remaining bytes before conversion, a count capped at 256, CIDs of fixed small size, and non-negative byte counters. |
| 2026-12-22 | Audit and finish all roadmaps thread (reviewing code of another thread that was already on main; requested by the coordinator because the `sast` job was red) | Semgrep dangerous-exec-command x1, `P2P-AI-Nodes/Go/internal/benchprov/stop_windows.go` (`ownGroup`) | Runs `taskkill.exe` by its full path in the Windows system folder (never found through `PATH`) with fixed flags and the numeric id of the process this code started; no shell, no outside text (CWE-78, CWE-426). |
| 2026-12-22 | Build embodied AI network in P2P-AI thread (requested by the coordinator) | 44 entries for 47 gosec findings in `P2P-AI-Gateways/Go/internal/gateway`, which older gosec versions had not reported because they read that package only in part | Each finding was read with the code that leads to it. **G703 (23):** the path is built from an id that must already be a key of the store (random, or checked by a pattern when it was loaded), from a file the gateway made itself, or from the operator's settings. **G115 (17):** the value is checked or capped before the conversion; the reason names the cap. **G704 (6):** four calls to the operator's own connector address, and two calls to registered nodes, which were a real fault; they are accepted now because the [node endpoint guard](../features/node-endpoint-guard.md) judges every connection. **G123 (1):** the client keeps no TLS sessions, so the pin is checked on every handshake. |
| 2026-12-22 | same | Semgrep `not-checked` x3 | `deploy/Dockerfile.node.go`: a container build file whose name ends in `.go`, so Semgrep reads it as Go. `trivy config` and the Dockerfile pin check read it. `.github/workflows/ci-cd.yml`: two rules about `curl` and `eval` fail inside Semgrep 1.184.0. Read by hand on 2026-12-22: no step runs either. **Read the workflow again when a step with `curl` is added, or when Semgrep is raised.** |
| 2026-12-22 | same | 18 entries for 20 gosec findings in Go files that are built only for Windows, and in `internal/sandbox/codex.go`, which only they lead to. CI had run gosec for Linux only | **G115 (11):** a Windows type is 32 bits wide by definition (process ids, tick counts, HRESULT), or the value is limited before; the reason names the limit. **G703 (5):** the runner's own log file and helper program, named by the operator and checked by pattern, never by a job. **G702 (2):** the operator's helper program with fixed arguments, and the job's own command, which that helper confines before it starts it. |
| 2026-12-22 | same | 2 entries replaced, `internal/sandbox/confine_linux.go` (gosec G702, Semgrep dangerous-syscall-exec) | The line was edited: the command now gets its environment from `jobenv.go`. Read again; running the job's command after confining it is still what the line is for. |
| 2026-12-22 | same | 4 entries removed, 1 reason corrected | No longer found with gosec v2.31.0: G115 in `accounts/totp.go` and twice in `internal/node/crypto.go`, G118 in `labartex/serve.go`. The reason for G704 in `internal/egress/proxy.go` also spoke of the gateway's calls to nodes, which it does not cover; it now names the proxy's own check. |
| 2026-12-26 | Finish network distributed runtime rows thread | 1 Semgrep entry, dangerous-exec-command in `P2P-AI-Gateways/Go/internal/toolexec/toolexec.go` | The confined tool process is the gateway itself with one constant argument; nothing from a request reaches the command line, and there is no shell. |
| 2026-12-26 | Fix P2P-AI network safety and trust faults thread | gosec G703 x1, `P2P-AI-Nodes/Go/internal/lab/lab.go` (`checkTarget`) | `os.Lstat` only asks whether the scan target exists and what kind of entry it is. The path is the lab job's own `P2P_LAB_TARGET`, inside the confined container that can already read the same workspace; a link or a device is refused and the error text holds no path. The author of the line wrote this entry, so the pull request asks for a second look at it. |
| 2026-12-22 | Audit and finish all roadmaps thread (Windows gateway repair, pull request 773) | 4 entries for 7 gosec findings in `P2P-AI-Gateways/Go/internal/gateway`, 1 removed | The flagged code is older than the change. gosec follows data through the calls of a package, and the new calls led it to these places. **G704 (2), `bench_hf.go`:** the constant host `https://huggingface.co`, names checked by pattern and escaped, no redirects. **G703 (2 entries, 5 lines), `SaveUACLPolicyAtomic`:** the operator's policy file, or an admin's path that must lie in the gateway's state folder. Removed: G703 at the rename in `core.go`, which now goes through `internal/replacefile`. |
| 2026-12-22 | same | Semgrep missing-unlock-before-return x1, `pay_settle.go` (`payLedger.begin`) | `begin` takes the ledger's lock for its caller, and all four callers give it back with `defer end()` on the next line. |
| 2026-12-26 | Build decentralized versions of popular services thread (the author of the code: the pull request needs another reviewer's approval) | gosec G703 x4, `cmd/p2phost/main.go` and `internal/peerhost` | The owner's own `--file` flag; a temporary file the program made itself, renamed within its own state folder; an id that must already be a key of the claims table, whose keys are checked site ids. `writeFile` also writes inbox files, whose names `tokenOK` checks. |
| 2026-12-26 | same | gosec G703 x2, `P2P-AI-Nodes/Go/internal/lendlimits/limits.go` (`read`) | The path of the limits file is the setting `P2P_LEND_LIMITS` or the settings folder of the person who runs the program, not network input; it must be a full path to a regular file that others cannot change. |
| 2026-12-26 | same | gosec G703 x3, `cmd/p2phost/page.go`; G704 x2, `internal/peerhost/client.go` (`do`, older code that new calls reach) | **G703:** the person's own `--file` and `--out` (a new file only), and a fixed name in a temporary folder the program made. **G704:** the host is a constant that is never resolved. The address comes from the person, an invite code, a form code or a later member list, so a TCP connection can open before a key is proven; nothing is sent until the other side proves the expected key; paths are built from checked ids and keys; no redirects. |
| 2026-12-26 | same | gosec G703, `cmd/p2phost/page.go`: the line of `--file` moved into `newDoc` | Same reason as above; no new finding in batch 5. |
| 2026-12-26 | Build peer sandboxes and tool controls thread | 1 gosec G704 entry, `P2P-AI-Nodes/Go/cmd/p2pcompose/relay.go` | The helper that carries a web preview to a program in the same workspace. It runs in a container on the workspace's closed network, takes a checked port, and refuses every numeric address but 127.0.0.1. |
| 2026-12-26 | Brainstorm Sheprd ideas thread (approved by the project owner) | Semgrep dangerous-exec-cmd x1, `P2P-AI-Nodes/Go/internal/fleetci/exec.go` (`start` of the supervisor) | The CI runner starts its own program again: path from `os.Executable`, one fixed word, no shell and no PATH search. |
| 2026-12-26 | same (approved by the project owner) | gosec G702 x1 and Semgrep dangerous-exec-command x1, both for one line of `P2P-AI-Nodes/Go/internal/hostapi/pty_linux.go` | The terminal of host access starts the shell that the machine's owner wrote in their own access file, never text from the other machine; the terminal is off by default. |
| 2027-01-02 | Plan autonomous decentralized distillation training | gosec G704 x2 and G703 x3, `P2P-AI-Nodes/Go/cmd/p2pwitness/main.go` | The address and the folder are the operator's own `--log` and `--witness` flags on the operator's host, not network input. Only https without redirects; proof files are named by verified hex and a number. Entered by the author of the program: a second reader should look at them in the pull request |

## Changing it
* **Add** an entry only after reading the code: run `scripts/sast_gate.py baseline ... --reason ... --by ... --date ...`
  and paste the printed entry. The reason must name the control that makes the line safe. A reviewer other than the
  author of the change should approve the pull request that adds it.
* **Remove** entries that `check` lists as "no longer found".
* An edit of a flagged line changes its hash and needs a new review.

## Risks of misconfiguring it
* A broad or careless entry hides a real vulnerability on that line for good. Keep reasons specific, never "false
  positive" alone. A reason must describe the code as it is: an address check at registration, for example, does not make
  a later connection safe.
* A `not-checked` entry covers its file for that rule until somebody removes it, whatever is added to the file.
* Deleting the file makes every high finding fail CI (fail closed), which is safe but blocks merges until reviewed.
