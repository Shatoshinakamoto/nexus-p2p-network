// Command p2plab is the native offline-security-lab engine (ADR-063,
// docs/features/offline-security-lab.md). It runs as the single step of a lab job, inside a
// sandbox container that has no network but its own loopback. It reads the person's own target
// from the workspace, runs local security tooling against it, optionally asks a model through the
// node's chat-only broker, and writes a SARIF + Markdown report to the collect folder.
//
// Usage (the lab runner sets argv and the environment; a person never calls this directly):
//
//	p2plab scan     -- profile the target, pick tools from the catalogue, run them, write the report (default)
//	p2plab plan     -- profile the target and print the tool plan (what would run and why) as JSON; runs no tool
//	p2plab catalog  -- print the embedded tool catalogue (internal/lab/catalog/pentest-tools.catalog.json)
//	p2plab replica  -- serve a recorded capture (HAR) of the person's own web app on loopback, or --summary it
//	                   (internal/labreplica, replica.go; B5)
//
// Environment (set by the lab runner, lab.go; never by the job):
//
//	P2P_LAB_ENGINE         native (this engine) | artex (handled by the engine image, not here)
//	P2P_LAB_INFER_SOCKET   the broker socket for model calls, or empty (then no model step)
//	P2P_LAB_OUT            the output folder to write the report to (default /work/out)
//	P2P_LAB_TARGET         the workspace subfolder holding the target (default: the workspace root)
//	P2P_LAB_MAX_FINDINGS   cap on findings kept, 1-10000 (default 2000)
//	P2P_LAB_MAX_COST       most expensive tool cost class to run: low | medium | high (default high)
//	P2P_LAB_SEMGREP_RULES  absolute path of the offline semgrep rule pack (default /opt/p2p-lab/semgrep-rules)
//	P2P_LAB_TRIVY_CACHE    absolute path of trivy's offline cache with db/trivy.db (default /opt/p2p-lab/trivy-cache)
//
// Trust boundaries: the target files and any model answer are untrusted (a person's code, which
// may be malicious or vulnerable by intent). The engine never executes the target; it reads it as
// data and runs fixed, allow-listed scanners. Output is written as data, never rendered.
//
// Security controls: no network use at all (the sandbox blocks it; this engine opens no sockets
// but the broker's Unix socket); the broker request carries chat text only (CWE-918); findings and
// the model answer are escaped when written to Markdown (CWE-79, CWE-116 for the reader);
// ReDoS-safe RE2 patterns (CWE-1333); bounded file sizes and counts (CWE-400, CWE-770); secrets
// found in the target are redacted in the human report (CWE-532).
//
// Tool choice: the embedded catalogue (internal/lab/catalog.go) lists every tool with its kind, languages,
// ecosystems, protocols, the CWE/OWASP ids it looks for, cost and approval needs; select.go picks the ones that fit
// the target and records a reason for every tool, run or not, in the report.
//
// Dependencies: Go standard library only. External tools (semgrep, bandit, gosec, trivy, gitleaks, flawfinder,
// shellcheck, checksec) are used only when present on the lab image's PATH; their absence is not an error.
package main

import (
	"fmt"
	"os"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
)

func main() {
	mode := "scan"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "replica" {
		// The replica is its own small command with flags (replica.go); it never runs the scan.
		os.Exit(runReplica(os.Args[2:], os.Stdout, os.Stderr))
	}
	if err := lab.Run(mode); err != nil {
		fmt.Fprintln(os.Stderr, "p2plab:", err)
		os.Exit(1)
	}
}
