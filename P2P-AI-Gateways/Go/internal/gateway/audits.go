package gateway

// audits.go -- POST /v1/audits/plan: how to audit one project (AUDIT-SEC-11, docs/features/any-project-audit.md).
//
// The caller sends the file names of their own project, or names a project they can read. The answer lists the kinds of
// project it is (51 types, from web apps to Linux kernel patches), the checks that fit, where each check can run (this
// network's offline lab, or nexus-audit on the caller's own computer), and the questions a reviewer answers by reading.
//
// Inputs and trust boundaries: the body is caller data checked against an allow-list without any address field (CWE-918).
// Project files are untrusted text: at most auditplan.MarkerBytes of a file are compared with patterns.
// Outputs: a plan. It starts nothing, sends nothing to a peer and stores nothing.
//
// Security controls: exists only while offline labs are on (NIST CM-7); key and rate limits as for a lab; a project the
// caller cannot read looks like one that does not exist (OWASP API1, CWE-639); capped names, list and answer (CWE-770);
// steps that would run the project's code are never placed in the network (NIST AC-6).
//
// Dependencies: Go standard library; the node module's auditplan package (the catalogue shared with nexus-engine).

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

const (
	// maxAuditNames is how many file names one request may carry; maxAuditName is the longest name in bytes.
	maxAuditNames = 20_000
	maxAuditName  = 512
	// maxAuditReads is how many project files one plan opens. Types found by name need none.
	maxAuditReads = 400
)

var auditRequestKeys = map[string]bool{"files": true, "project_id": true, "depth": true, "authorization": true}

// auditRequest is a checked body: names or a project, never both.
type auditRequest struct {
	files            []string
	projectID, depth string
	statement        string
}

// parseAuditRequest checks the body of POST /v1/audits/plan.
//
// Security: allow-list of keys; names are plain relative slash paths without control characters (CWE-20, CWE-22). They
// are only compared with patterns, so a strange name can at worst give the caller a strange plan.
func parseAuditRequest(b Map) (auditRequest, *apiErr) {
	bad := func(msg string) (auditRequest, *apiErr) {
		return auditRequest{}, newErr(400, msg, "invalid_request")
	}
	for k := range b {
		if !auditRequestKeys[k] {
			return bad("audit_field_not_allowed: a plan takes files or project_id, depth and authorization only")
		}
	}
	q := auditRequest{depth: "standard"}
	if v, set := b["depth"]; set {
		s, _ := v.(string)
		if !auditplan.Depth(s) {
			return bad("depth must be quick, standard or deep")
		}
		q.depth = s
	}
	// SECURITY: the same statement a lab asks for, so that no audit starts from a project somebody may not test.
	am, _ := b["authorization"].(Map)
	q.statement, _ = am["statement"].(string)
	if q.statement != "own_code" && q.statement != "authorized" {
		return bad(`authorization.statement must be "own_code" or "authorized" (you confirm you own the project or are authorized to audit it)`)
	}
	q.projectID, _ = b["project_id"].(string)
	raw, _ := b["files"].([]any)
	if (q.projectID == "") == (len(raw) == 0) {
		return bad("give files (a list of file names) or project_id, not both")
	}
	if len(raw) > maxAuditNames {
		return bad(fmt.Sprintf("files holds more than %d names", maxAuditNames))
	}
	for i, x := range raw {
		s, _ := x.(string)
		if !auditNameOK(s) {
			return bad(fmt.Sprintf("files[%d] must be a relative path with / of at most %d bytes", i, maxAuditName))
		}
		q.files = append(q.files, s)
	}
	return q, nil
}

// auditNameOK reports whether s is a plain relative slash path.
func auditNameOK(s string) bool {
	if s == "" || len(s) > maxAuditName || s[0] == '/' || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// handleAuditPlan serves POST /v1/audits/plan.
func (g *Gateway) handleAuditPlan(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.labs == nil || g.Cfg.Exec == "" || g.Cfg.Exec == "off" {
		return newErr(404, "not found", "not_found")
	}
	key, e := g.auth(ip, r, g.Cfg.Exec == "admin")
	if e != nil {
		return e
	}
	if e := g.enforce(key); e != nil {
		return e
	}
	b, e := g.readBodyLimit(w, r, g.Cfg.RunMaxRequestBytes)
	if e != nil {
		return e
	}
	q, e := parseAuditRequest(b)
	if e != nil {
		return e
	}
	cat, err := auditplan.Load()
	if err != nil {
		// SECURITY: details stay in the log (CWE-209); without a valid catalogue there is no plan.
		log.Printf("audit plan: %v", err)
		return newErr(500, "the audit catalogue is not usable", "internal")
	}
	var read auditplan.Reader
	if q.projectID != "" {
		if g.projects == nil {
			return newErr(404, "the project was not found", "not_found")
		}
		p, role, err := g.projects.Get(key.ID, q.projectID)
		if err != nil || p == nil || !roleAtLeast(role, roleViewer) {
			return newErr(404, "the project was not found", "not_found")
		}
		for f := range p.Files {
			q.files = append(q.files, f)
		}
		sort.Strings(q.files)
		opened := 0
		read = func(rel string) string {
			// SECURITY: rel comes from the project's own manifest; the number of files opened is capped (CWE-770).
			if opened++; opened > maxAuditReads {
				return ""
			}
			t, err := g.readProjectText(p, rel, auditplan.MarkerBytes)
			if err != nil {
				return "" // too large, not text or not scanned yet: its name still counts
			}
			return string(t)
		}
	}
	plan := cat.Build(q.files, read, q.depth)
	out := Map{"plan": plan, "authorization": q.statement,
		"own_computer": "nexus-audit check <folder> --own \"<why you may audit it>\""}
	// A project small enough for one lab gets the ready body; the caller sends it to POST /v1/labs themselves.
	if q.projectID != "" && len(q.files) > 0 && len(q.files) <= runMaxFiles {
		in := make([]any, len(q.files))
		for i, f := range q.files {
			in[i] = Map{"project_id": q.projectID, "path": f}
		}
		out["lab_request"] = Map{"engine": "native", "inputs": in, "authorization": Map{"statement": q.statement}}
	}
	return ok(w, out)
}
