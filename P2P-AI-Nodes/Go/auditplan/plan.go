package auditplan

// plan.go -- recognises the kinds of project in a file list and writes the audit plan (AUDIT-SEC-10).
//
// Inputs and trust boundaries: file names (and, through the read callback, text) of the audited project: untrusted.
// Outputs: a Plan that says for each step where it can run. A plan starts nothing.
//
// Security: a step that would execute the project's code is marked needs_approval and is never placed in the network's
// lab, which only reads its target (NIST AC-6). Every text in a plan comes from the catalogue, except the example file
// names, which are the caller's own (CWE-79: consumers show them as text).

import (
	"sort"
)

const (
	// PlanSchema names the plan format.
	PlanSchema = "nexus-audit-network-plan/v1"
	// MaxFiles is how many file names one plan reads.
	MaxFiles = 100_000
	// MarkerBytes is how much of a file a reader should return for a content marker.
	MarkerBytes = 256 << 10
	// markerFiles is how many files are opened per content marker.
	markerFiles = 200
	maxEvidence = 5
)

// Reader returns the start of a project file as text, or "" when it cannot. It gets only names from the file list.
type Reader func(rel string) string

// Detected is one project type that was found.
type Detected struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	Evidence []string `json:"evidence"`
	Count    int      `json:"count"`
	// Review are the questions a person or a model answers by reading; no scanner answers them.
	Review []string `json:"review"`
}

// Step is one check of a plan.
type Step struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Finds   string   `json:"finds"`
	Licence string   `json:"licence"`
	Because []string `json:"because"` // project types; empty = every project
	// Where is "lab" (POST /v1/labs runs it) or "own-computer" (the nexus-audit program of nexus-engine runs it).
	Where         string `json:"where"`
	LabTool       string `json:"lab_tool,omitempty"`
	RunsCode      bool   `json:"runs_project_code"`
	NeedsApproval bool   `json:"needs_approval"`
	Needs         string `json:"needs"` // none, rules or advisory-db
	Depth         string `json:"depth"`
}

// Plan is the answer.
type Plan struct {
	Schema        string     `json:"schema"`
	CatalogSHA256 string     `json:"catalog_sha256"`
	Files         int        `json:"files"`
	Truncated     bool       `json:"truncated"`
	Types         []Detected `json:"types"`
	Steps         []Step     `json:"steps"`
	// Isolation is the strongest isolation a found type asks for when its code runs: process, container or vm.
	Isolation string   `json:"isolation"`
	Notes     []string `json:"notes"`
}

// LabTools maps a step of this catalogue to the lab tool that does the same work without running the project's code.
// internal/lab has a test that every value is a runnable lab tool.
var LabTools = map[string]string{
	"nx-rules": "p2plab-rules", "nx-elf": "checksec", "gitleaks": "gitleaks", "semgrep": "semgrep",
	"osv-scanner": "trivy-fs", "flawfinder": "flawfinder", "shellcheck": "shellcheck", "hadolint": "hadolint",
	"bandit": "bandit", "gosec": "gosec",
}

var rank = map[string]int{"process": 0, "container": 1, "vm": 2, "quick": 0, "standard": 1, "deep": 2}

// Detect lists the project types in files (slash paths). read may be nil: then only file names count.
func (c *Catalog) Detect(files []string, read Reader) []Detected {
	out := []Detected{}
	for i := range c.Types {
		t := &c.Types[i]
		seen := map[string]bool{}
		d := Detected{ID: t.ID, Name: t.Name, Group: t.Group, Evidence: []string{}, Review: t.Review}
		add := func(f string) {
			if !seen[f] {
				seen[f] = true
				if len(d.Evidence) < maxEvidence {
					d.Evidence = append(d.Evidence, f)
				}
			}
		}
		for _, f := range files {
			for _, m := range t.Files {
				if nameMatches(m, f) {
					add(f)
					break
				}
			}
		}
		if read != nil {
			for j := range t.Content {
				m, opened := &t.Content[j], 0
				for _, f := range files {
					if !nameMatches(m.File, f) {
						continue
					}
					if opened++; opened > markerFiles {
						break
					}
					if m.re.MatchString(read(f)) {
						add(f)
					}
				}
			}
		}
		if d.Count = len(seen); d.Count > 0 {
			out = append(out, d)
		}
	}
	return out
}

// Depth reports whether s is an audit depth.
func Depth(s string) bool { return s == "quick" || s == "standard" || s == "deep" }

// Build makes the plan for a file list. depth is quick, standard or deep (see Depth).
func (c *Catalog) Build(files []string, read Reader, depth string) Plan {
	p := Plan{Schema: PlanSchema, CatalogSHA256: CatalogSHA256, Isolation: "process", Notes: []string{}}
	files = append([]string(nil), files...)
	sort.Strings(files)
	if len(files) > MaxFiles {
		files, p.Truncated = files[:MaxFiles], true
		p.Notes = append(p.Notes, "The file list is longer than one plan reads; project types may be missing.")
	}
	p.Files = len(files)
	p.Types = c.Detect(files, read)
	if read == nil {
		p.Notes = append(p.Notes, "Only file names were read, so types that show in a file's text (web services, agents, kernel patches) may be missing. nexus-audit reads the text too.")
	}
	because := map[string][]string{}
	for _, d := range p.Types {
		for i := range c.Types {
			if t := &c.Types[i]; t.ID == d.ID {
				if rank[t.Isolation] > rank[p.Isolation] {
					p.Isolation = t.Isolation
				}
				for _, tool := range t.Tools {
					because[tool] = append(because[tool], t.ID)
				}
			}
		}
	}
	always := map[string]bool{}
	for _, id := range c.Always {
		always[id] = true
	}
	for _, t := range c.Tools {
		if (!always[t.ID] && because[t.ID] == nil) || rank[t.Depth] > rank[depth] {
			continue
		}
		s := Step{ID: t.ID, Name: t.Name, Finds: t.Finds, Licence: t.Licence, Because: because[t.ID], Where: "own-computer",
			RunsCode: t.RunsCode, NeedsApproval: t.RunsCode, Needs: t.Needs, Depth: t.Depth}
		if s.Because == nil {
			s.Because = []string{}
		}
		// SECURITY: the lab reads its target and never executes it, so a step that runs code stays out of it.
		if lab := LabTools[t.ID]; lab != "" && !t.RunsCode {
			s.Where, s.LabTool = "lab", lab
		}
		p.Steps = append(p.Steps, s)
	}
	return p
}
