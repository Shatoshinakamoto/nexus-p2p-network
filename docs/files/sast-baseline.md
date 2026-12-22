# `.sast-baseline.json` - reviewed SAST findings

## What it is
The list of high-severity static-analysis findings that were reviewed and accepted. `scripts/sast_gate.py`
([commands/sast-gate.md](../commands/sast-gate.md)) reads it in the CI job `sast`; a high finding not in it fails the
job. It lives at the repository root. Nothing at run time reads it.

## Format
JSON: `{"about": "...", "entries": [ ... ]}`. Each entry:

| Field | Meaning |
|---|---|
| `tool` | `bandit`, `gosec` or `semgrep` |
| `rule` | the scanner's rule id (`G703`, `B602`, `go.lang.security.audit...`) |
| `file` | path from the repository root, forward slashes |
| `line_sha256` | first 16 hex of the SHA-256 of the flagged line, spaces trimmed |
| `line_at_review` | the line number at review time (information only; not matched) |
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
58 entries, all added 2026-11-12 by the enterprise-release thread (requested by Pheonix: "SAST in the pipeline"). Each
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
| 2026-12-21 | Plan network benchmark scoring thread (NBS-16/17) | gosec G703 x4, `P2P-AI-Nodes/Go/cmd/p2pbench/main.go` (`readKey`, `readAdvertKey`) | The paths are the operator's own `--key-file` / `--advert-key` flags on the operator's host, not network input; the file must be regular, not a link, owner-only, and is read with a 1-4 KiB cap. |
| 2026-12-21 | same | Semgrep dangerous-exec-command x1, `P2P-AI-Nodes/Go/internal/benchprov/provider.go` (`runRunner`) | Runs the operator's own runner (absolute path from the command line), fixed argv, no shell; gateway lease values reach it only as pattern-checked `NEXUS_BENCH_*` variables. The gosec G115 in `disk_unix.go` found in the same review was fixed (bounded arithmetic), not baselined. |
| 2026-12-22 | Build NXDB shared robot body rows thread (reviewing code of other threads that was already on main) | gosec G703 x6, `cmd/p2pbench/main.go` (`vault-open`) and `cmd/p2pshare/main.go` | Paths are the operator's own flags or environment on the operator's host, or the verified manifest CID; regular-file, size, owner-only and `O_EXCL` checks stand in front of them. |
| 2026-12-22 | same | gosec G115 x9, `sharestore/sharestore.go` and `internal/reach/relayallow.go` | Lengths checked against the remaining bytes before conversion, a count capped at 256, CIDs of fixed small size, and non-negative byte counters. |
| 2026-12-22 | Audit and finish all roadmaps thread (reviewing code of another thread that was already on main; requested by the coordinator because the `sast` job was red) | Semgrep dangerous-exec-command x1, `P2P-AI-Nodes/Go/internal/benchprov/stop_windows.go` (`ownGroup`) | Runs `taskkill.exe` by its full path in the Windows system folder (never found through `PATH`) with fixed flags and the numeric id of the process this code started; no shell, no outside text (CWE-78, CWE-426). |

## Changing it
* **Add** an entry only after reading the code: run `scripts/sast_gate.py baseline ... --reason ... --by ... --date ...`
  and paste the printed entry. The reason must name the control that makes the line safe. A reviewer other than the
  author of the change should approve the pull request that adds it.
* **Remove** entries that `check` lists as "no longer found".
* An edit of a flagged line changes its hash and needs a new review.

## Risks of misconfiguring it
* A broad or careless entry hides a real vulnerability on that line for good. Keep reasons specific, never "false
  positive" alone.
* Deleting the file makes every high finding fail CI (fail closed), which is safe but blocks merges until reviewed.
