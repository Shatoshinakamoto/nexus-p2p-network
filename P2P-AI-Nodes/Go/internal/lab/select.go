package lab

// select.go -- picks the lab's tools for one target from the catalogue and explains every choice (ADR-063;
// docs/features/offline-security-lab.md, "Tool selection").
//
// How: each catalogue entry is checked in a fixed order of gates -- status, phase possible now, match against the
// target profile (universal / language / ecosystem / iac / binary / protocol), executable present, offline data
// present, cost budget, approval -- and the first gate that fails becomes the plain-words reason it is skipped.
// Tools that pass are ordered by kind and cost. The plan goes into the report, so "no findings" can never be read
// as "everything was checked".
//
// Inputs and trust boundaries: the catalogue (embedded, trusted, validated), the profile (derived from untrusted
// files but only names and counts), and the runner's environment (trusted: set by the lab runner, never by the
// job). P2P_LAB_SEMGREP_RULES / P2P_LAB_TRIVY_CACHE must be absolute, clean paths.
//
// Security controls: deterministic and explainable (NIST AU-3: the report records what ran and why); deny by
// default for approval-gated tools -- a per-run tool is selected only when the owner named it in the lab request's
// approve_tools, which the runner passes as P2P_LAB_APPROVED_TOOLS from the gateway-signed job and signs into the
// attestation (NIST AC-6, AU-10; OWASP LLM06); the gateway operator can make more tools per-run
// (P2P_LAB_REQUIRE_APPROVAL, same path), which only adds gates; dynamic tools are never selected while the lab has no running
// target (since B5 part 2 the target can be the recorded-capture replica on loopback); executables are resolved
// with exec.LookPath on bare names only (CWE-426 mitigated by the image's fixed PATH).
// Dependencies: Go standard library only.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

// Default locations of the offline data sets in the lab images (deploy/Dockerfile.sandbox.lab-toolbox).
const (
	defSemgrepRules = "/opt/p2p-lab/semgrep-rules"
	defTrivyCache   = "/opt/p2p-lab/trivy-cache"
)

// PlanItem is one tool's decision.
type PlanItem struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Phase    string   `json:"phase"`
	Run      bool     `json:"run"`
	Reason   string   `json:"reason"`
	Detects  []string `json:"detects"`
	Approval string   `json:"approval"`
}

// Plan is the selector's whole answer.
type Plan struct {
	Languages  map[string]int `json:"languages"`
	Ecosystems []string       `json:"ecosystems"`
	IaC        []string       `json:"iac"`
	Binaries   int            `json:"binaries"`
	// Captures is how many HAR recordings were found; DynamicTarget says what dynamic tools run against.
	Captures      int        `json:"captures,omitempty"`
	DynamicTarget string     `json:"dynamic_target,omitempty"`
	Items         []PlanItem `json:"items"`
	// ProjectTypes are the kinds of project found, with the questions a reviewer answers by reading. Elsewhere are
	// checks that fit but do not run in this lab; nexus-audit runs them on the owner's computer (AUDIT-SEC-12).
	ProjectTypes []auditplan.Detected `json:"project_types,omitempty"`
	Elsewhere    []auditplan.Step     `json:"elsewhere,omitempty"`
}

// SelectOptions are the run conditions the selector needs.
type SelectOptions struct {
	// Dynamic is true only when a target is running on loopback inside this lab: since B5 part 2 the
	// recorded-capture replica of a HAR input. DynamicTarget names it in plain words for the plan.
	Dynamic       bool
	DynamicTarget string
	// Approved are the catalogue ids the owner approved for this run (P2P_LAB_APPROVED_TOOLS); nil = none.
	Approved map[string]bool
	// RequireApproval are catalogue ids the gateway operator made per-run on top of the catalogue's own per-run
	// tools (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL -> signed lab.require_approval -> P2P_LAB_REQUIRE_APPROVAL, set
	// by the runner). It can only add a gate, never remove one; nil = the catalogue decides alone.
	RequireApproval map[string]bool
	// MaxCost is the most expensive cost class allowed: low | medium | high.
	MaxCost string
	// LookPath resolves an executable name (exec.LookPath in production; a fake in tests).
	LookPath func(string) (string, error)
	// DataPath returns the local path of a named offline data set, or "" when it is not available.
	DataPath func(string) string
}

// DefaultSelectOptions reads the runner-set environment.
func DefaultSelectOptions() SelectOptions {
	maxCost := os.Getenv("P2P_LAB_MAX_COST")
	if !catCosts[maxCost] {
		maxCost = "high"
	}
	return SelectOptions{Dynamic: false, MaxCost: maxCost, LookPath: exec.LookPath, DataPath: envDataPath,
		Approved:        approvedFromEnv(os.Getenv("P2P_LAB_APPROVED_TOOLS")),
		RequireApproval: approvedFromEnv(os.Getenv("P2P_LAB_REQUIRE_APPROVAL"))}
}

// approvedFromEnv reads a runner-set tool id list (P2P_LAB_APPROVED_TOOLS or P2P_LAB_REQUIRE_APPROVAL):
// comma-separated catalogue ids. Ids that do not match the catalogue pattern are ignored (the runner already
// refused them; CWE-20). At most 16 are read.
func approvedFromEnv(v string) map[string]bool {
	if v == "" {
		return nil
	}
	m := map[string]bool{}
	for _, id := range strings.Split(v, ",") {
		if len(m) >= 16 {
			break
		}
		if id = strings.TrimSpace(id); reCatID.MatchString(id) {
			m[id] = true
		}
	}
	return m
}

// envDataPath maps a data-set name to its directory if it exists. Only absolute clean paths from the runner's
// environment are accepted (CWE-22); anything else falls back to the image default.
func envDataPath(name string) string {
	var env, def, mustHave string
	switch name {
	case "semgrep-rules":
		env, def = "P2P_LAB_SEMGREP_RULES", defSemgrepRules
	case "trivy-db":
		env, def, mustHave = "P2P_LAB_TRIVY_CACHE", defTrivyCache, filepath.Join("db", "trivy.db")
	default:
		return "" // no other data set is shipped yet
	}
	dir := def
	if v := os.Getenv(env); v != "" && filepath.IsAbs(v) && filepath.Clean(v) == v {
		dir = v
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return ""
	}
	if mustHave != "" {
		if fi, err := os.Stat(filepath.Join(dir, mustHave)); err != nil || !fi.Mode().IsRegular() {
			return ""
		}
	}
	return dir
}

var costRank = map[string]int{"low": 0, "medium": 1, "high": 2}

// kindOrder runs cheap, high-signal kinds first.
var kindOrder = map[string]int{"secrets": 0, "sast": 1, "sca": 2, "iac": 3, "binary": 4, "crypto": 5,
	"fingerprint": 6, "network": 7, "dast": 8, "fuzz": 9, "password-audit": 10, "reverse-eng": 11, "host-audit": 12}

// SelectTools decides, for every catalogue entry, whether it runs on this profile and why.
func SelectTools(cat *Catalog, prof Profile, opt SelectOptions) Plan {
	plan := Plan{Languages: prof.Languages, Ecosystems: prof.Ecosystems, IaC: prof.IaC, Binaries: len(prof.Binaries),
		Captures: len(prof.Captures)}
	if opt.Dynamic {
		plan.DynamicTarget = opt.DynamicTarget
	}
	for _, e := range cat.Tools {
		run, reason := decide(e, prof, opt)
		// The plan shows the approval that applied to this run: the operator's setting can raise "none" to
		// "per-run" (never the other way).
		approval := e.Approval
		if opt.RequireApproval[e.ID] {
			approval = "per-run"
		}
		plan.Items = append(plan.Items, PlanItem{ID: e.ID, Name: e.Name, Kind: e.Kind, Phase: e.Phase, Run: run,
			Reason: reason, Detects: e.Detects, Approval: approval})
	}
	sort.SliceStable(plan.Items, func(i, j int) bool {
		a, b := plan.Items[i], plan.Items[j]
		if a.Run != b.Run {
			return a.Run
		}
		if !a.Run {
			return a.ID < b.ID
		}
		if kindOrder[a.Kind] != kindOrder[b.Kind] {
			return kindOrder[a.Kind] < kindOrder[b.Kind]
		}
		return a.ID < b.ID
	})
	return plan
}

// decide applies the gates in order; the first failing gate is the reason.
func decide(e CatalogEntry, prof Profile, opt SelectOptions) (bool, string) {
	match, why := matches(e, prof)
	if e.Status == "builtin" {
		if e.Universality == "universal" {
			return true, "always runs (built-in line rules)"
		}
		if !match {
			return false, why
		}
		return true, "built in: " + why
	}
	if e.Status == "planned" {
		if match {
			return false, "planned: would apply (" + why + ") but is not runnable in this engine yet"
		}
		return false, "planned: " + why
	}
	switch e.Phase {
	case "dynamic":
		if !opt.Dynamic {
			return false, "dynamic phase: needs the app running on loopback in this lab (upload a HAR recording of it, or use the ARTEX engine's target-app runner)"
		}
		why = "runs against " + opt.DynamicTarget
	case "binary":
		if len(prof.Binaries) == 0 {
			return false, "binary phase: no built binaries found in the target"
		}
	}
	if !match {
		return false, why
	}
	if _, err := opt.LookPath(e.Bin); err != nil {
		return false, fmt.Sprintf("not installed in this lab image (%s); the toolbox image has it", e.Bin)
	}
	// A tool whose helper is missing would run and report nothing (gosec without go prints an empty result),
	// so a missing helper is a skip with a reason, never a silent "no findings" (NIST SI-11, AU-3).
	for _, r := range e.Requires {
		if _, err := opt.LookPath(r); err != nil {
			return false, fmt.Sprintf("%s needs the %s command, which this lab image lacks; the toolbox image has it", e.Bin, r)
		}
	}
	for _, d := range e.Data {
		if opt.DataPath(d) == "" {
			return false, "offline data set " + d + " is not present in this image"
		}
	}
	if costRank[e.Cost] > costRank[opt.MaxCost] {
		return false, "cost " + e.Cost + " is above this run's budget (" + opt.MaxCost + ")"
	}
	// SECURITY: deny by default. A per-run tool runs only when the owner approved it for this run in the lab
	// request (approve_tools), passed by the runner from the signed job (NIST AC-6; OWASP LLM06). The gateway
	// operator can make any other tool per-run too (RequireApproval); that only ever adds this gate.
	byOperator := e.Approval != "per-run" && opt.RequireApproval[e.ID]
	if e.Approval == "per-run" || byOperator {
		if !opt.Approved[e.ID] {
			if byOperator {
				return false, "this gateway's operator requires a per-run approval for it (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL); name it in approve_tools"
			}
			return false, "needs a per-run approval from the owner (approve_tools in the lab request)"
		}
		why += "; approved for this run by the owner"
	}
	return true, why
}

// matches says whether the entry applies to the profile, with the evidence in words.
func matches(e CatalogEntry, prof Profile) (bool, string) {
	switch e.Universality {
	case "universal":
		return true, "applies to any target"
	case "language":
		var hit []string
		for _, l := range e.Languages {
			if n := prof.Languages[l]; n > 0 {
				hit = append(hit, fmt.Sprintf("%s (%d files)", l, n))
			}
		}
		if len(hit) == 0 {
			return false, "no " + strings.Join(e.Languages, "/") + " files in the target"
		}
		return true, "found " + strings.Join(hit, ", ")
	case "ecosystem":
		var hit []string
		for _, x := range e.Ecosystems {
			if contains(prof.Ecosystems, x) {
				hit = append(hit, x+" ("+strings.Join(prof.Manifests[x], ", ")+")")
			}
		}
		if len(hit) == 0 {
			return false, "no package manifests for " + strings.Join(e.Ecosystems, "/")
		}
		return true, "found " + strings.Join(hit, ", ")
	case "iac":
		var hit []string
		for _, x := range e.IaC {
			if contains(prof.IaC, x) {
				hit = append(hit, x)
			}
		}
		if len(hit) == 0 {
			return false, "no " + strings.Join(e.IaC, "/") + " files in the target"
		}
		return true, "found " + strings.Join(hit, ", ") + " files"
	case "binary":
		if len(prof.Binaries) == 0 {
			return false, "no built binaries in the target"
		}
		return true, fmt.Sprintf("found %d ELF binaries", len(prof.Binaries))
	case "protocol":
		// Protocols are known only once the app runs; the dynamic gate decides first.
		return true, "speaks " + strings.Join(e.Protocols, "/") + " when the app runs"
	case "capture":
		if len(prof.Captures) == 0 {
			return false, "no HAR recording of the app among the inputs"
		}
		return true, fmt.Sprintf("found %d HAR recording(s)", len(prof.Captures))
	}
	return false, "unknown universality"
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
