// Package auditplan knows how to audit any kind of project: 51 project types from web apps to Linux kernel patches,
// the scanners that fit each type, line rules, and the questions a reviewer has to answer by reading (AUDIT-SEC-10,
// docs/features/any-project-audit.md).
//
// Place in the project: the gateway's POST /v1/audits/plan and the offline lab (internal/lab) use this one copy.
// nexus-engine's nexus-audit program carries the same catalogue file; CatalogSHA256 is pinned in both repositories, so
// a change on one side alone fails a test.
//
// Inputs and trust boundaries: the catalogue is compiled in and reviewed. File names and text of the audited project are
// untrusted: they are only compared with patterns, never executed or used as a path here.
//
// Security controls: RE2 patterns, linear time (CWE-1333); capped inputs and outputs (CWE-400, CWE-770); a plan never
// carries a command taken from the project (CWE-78, NIST CM-7).
//
// Dependencies: Go standard library only.
package auditplan

import (
	"bytes"
	"crypto/sha256"
	_ "embed" // the catalogue is part of the program
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

//go:embed catalog/audit-playbooks-v1.json
var catalogJSON []byte

// CatalogSHA256 is the digest of the catalogue file; crates/nexus-audit/src/catalog.rs in nexus-engine has the same one.
const CatalogSHA256 = "1905c797a5f44801baa51d0776c342fdb85b3ca1400d61be78024504698b299a"

// Tool is one scanner or built-in check. Field meanings: docs/files/audit-playbooks-catalog.md.
type Tool struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Bin      string            `json:"bin"`
	Argv     []string          `json:"argv"`
	Parser   string            `json:"parser"`
	Finds    string            `json:"finds"`
	Licence  string            `json:"licence"`
	Homepage string            `json:"homepage"`
	Needs    string            `json:"needs"`
	OKExit   []int             `json:"ok_exit"`
	RunsCode bool              `json:"runs_project_code"`
	Env      map[string]string `json:"env"`
	Depth    string            `json:"depth"`
}

// Marker is a text pattern in a named file that shows a project type.
type Marker struct {
	File    string `json:"file"`
	Pattern string `json:"pattern"`
	re      *regexp.Regexp
}

// ProjectType is one kind of project.
type ProjectType struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Group     string   `json:"group"`
	Files     []string `json:"files"`
	Content   []Marker `json:"content"`
	Tools     []string `json:"tools"`
	Isolation string   `json:"isolation"`
	Review    []string `json:"review"`
}

// Rule is one line rule.
type Rule struct {
	ID         string   `json:"id"`
	Exts       []string `json:"exts"`
	Pattern    string   `json:"pattern"`
	Unless     string   `json:"unless"`
	CWE        string   `json:"cwe"`
	Level      string   `json:"level"`
	Message    string   `json:"message"`
	re, except *regexp.Regexp
}

// Catalog is the whole file.
type Catalog struct {
	Schema  string        `json:"schema"`
	Version string        `json:"version"`
	Always  []string      `json:"always"`
	Tools   []Tool        `json:"tools"`
	Types   []ProjectType `json:"types"`
	Rules   []Rule        `json:"rules"`
}

// Load returns the catalogue, checked and compiled once.
//
// Security: a file that does not match the pinned digest, has unknown fields or a pattern RE2 refuses is an error, and
// callers stop (fail closed, NIST SI-7).
var Load = sync.OnceValues(func() (*Catalog, error) {
	sum := sha256.Sum256(catalogJSON)
	if hex.EncodeToString(sum[:]) != CatalogSHA256 {
		return nil, fmt.Errorf("the audit catalogue does not match its pinned digest")
	}
	dec := json.NewDecoder(bytes.NewReader(catalogJSON))
	dec.DisallowUnknownFields()
	c := &Catalog{}
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("audit catalogue: %w", err)
	}
	var err error
	for i := range c.Types {
		for j := range c.Types[i].Content {
			m := &c.Types[i].Content[j]
			if m.re, err = regexp.Compile(m.Pattern); err != nil {
				return nil, fmt.Errorf("audit catalogue, type %s: %w", c.Types[i].ID, err)
			}
		}
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.re, err = regexp.Compile(r.Pattern); err != nil {
			return nil, fmt.Errorf("audit catalogue, rule %s: %w", r.ID, err)
		}
		if r.Unless != "" {
			if r.except, err = regexp.Compile(r.Unless); err != nil {
				return nil, fmt.Errorf("audit catalogue, rule %s: %w", r.ID, err)
			}
		}
	}
	return c, nil
})

// base returns the last part of a slash path.
func base(rel string) string { return rel[strings.LastIndexByte(rel, '/')+1:] }

// nameMatches reports whether rel fits a marker: "*.ext", "folder/name", "folder/*" or a plain file name.
func nameMatches(marker, rel string) bool {
	if ext, ok := strings.CutPrefix(marker, "*"); ok {
		b := base(rel)
		return len(b) > len(ext) && strings.HasSuffix(b, ext)
	}
	if dir, ok := strings.CutSuffix(marker, "/*"); ok {
		i := strings.LastIndexByte(rel, '/')
		return i >= 0 && (rel[:i] == dir || strings.HasSuffix(rel[:i], "/"+dir))
	}
	if strings.ContainsRune(marker, '/') {
		return rel == marker || strings.HasSuffix(rel, "/"+marker)
	}
	return base(rel) == marker
}

// extMatches reports whether rel belongs to a rule's list of endings or whole names ("*" is every file).
func extMatches(exts []string, rel string) bool {
	b := base(rel)
	for _, e := range exts {
		if e == "*" || b == e || (strings.HasPrefix(e, ".") && len(b) > len(e) && strings.HasSuffix(b, e)) {
			return true
		}
	}
	return false
}

// maxLine is the longest line the rules read; longer ones are generated code or data.
const maxLine = 2000

// RulesFor returns the line rules that apply to a file name.
func (c *Catalog) RulesFor(rel string) []*Rule {
	var out []*Rule
	for i := range c.Rules {
		if extMatches(c.Rules[i].Exts, rel) {
			out = append(out, &c.Rules[i])
		}
	}
	return out
}

// Hits reports whether the rule marks one line of the file rel. Lines that are only a comment never match.
func (r *Rule) Hits(rel, line string) bool {
	return len(line) <= maxLine && r.re.MatchString(line) && !isComment(rel, line) &&
		(r.except == nil || !r.except.MatchString(line))
}

// isComment reports whether a line is only a comment in the common languages.
func isComment(rel, line string) bool {
	t := strings.TrimLeft(line, " \t")
	switch b := base(rel); b[strings.LastIndexByte(b, '.')+1:] {
	case "py", "sh", "bash", "rb", "yml", "yaml", "tf", "service", "Dockerfile":
		return strings.HasPrefix(t, "#")
	}
	return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "* ") || t == "*"
}
