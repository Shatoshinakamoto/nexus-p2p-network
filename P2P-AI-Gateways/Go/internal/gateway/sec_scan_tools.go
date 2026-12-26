// sec_scan_tools.go -- the "sec-scan" gateway toolkit (0.1.0): `sec_scan`, an offline, zero-exec static scanner
// for secrets, risky code patterns and dependency manifest issues in a project's workspace copy (guide:
// docs/features/sec-scan.md; roadmap: docs/features/tool-capability-plan.md item 11).
//
// Purpose: gives models and Autopilot runs an immediate offline security sweep without requiring new container
// images or outbound network calls. It reads workspace files through the node's own `list_files` and `read_file`
// tools (never exec, never network), applies fixed linear-time RE2 rules (CWE-1333), and returns redacted findings
// grouped by severity and category.
//
// Inputs / trust boundary: `path` (optional folder, checked like every path argument), `include_deps` (bool, default
// true), `max_findings` (1..=100, default 50). The node's file listings and file contents are UNTRUSTED project data.
// Output: {count, files_scanned, truncated, findings, summary} marked untrusted like every tool result.
//
// SECURITY controls:
//   - Read class only: no write, no exec, no network (NIST AC-3, AC-6). Runs only `list_files` and `read_file`.
//   - Secret redaction: matched secret text is NEVER echoed in any finding, message or log line (CWE-532, CWE-798).
//   - Linear-time RE2 expressions only (no ReDoS, CWE-1333); every path is checked by `validToolPath` (CWE-22).
//   - Bounded work and output: at most secScanMaxFiles files, secScanMaxReadBytes per file, secScanMaxFindings
//     findings returned (CWE-400, CWE-770).
//   - Fixed error codes and messages (CWE-209).
package gateway

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	secScanToolkitVersion = "0.1.0"
	secScanMaxEntries     = 400
	secScanMaxFiles       = 80
	secScanMaxReadBytes   = 64 << 10
	secScanMaxFindings    = 100
	secScanDefaultLimit   = 50
)

type secScanRule struct {
	ID       string
	Category string // "secret" | "sast" | "deps"
	Severity string // "high" | "medium" | "low"
	CWE      string
	Message  string
	Re       *regexp.Regexp
	Exts     map[string]bool // empty = all scanned text files
}

var (
	secScanSkipDirs = []string{"/.git/", "/node_modules/", "/target/", "/dist/", "/build/", "/__pycache__/", "/.venv/", "/vendor/"}

	secScanTextExts = map[string]bool{
		".go": true, ".py": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
		".ts": true, ".tsx": true, ".rs": true, ".sh": true, ".bash": true, ".ps1": true,
		".yaml": true, ".yml": true, ".toml": true, ".json": true, ".env": true, ".cfg": true,
		".ini": true, ".conf": true, ".c": true, ".h": true, ".cpp": true, ".hpp": true,
		".java": true, ".rb": true, ".php": true, ".sql": true, ".txt": true,
	}

	secScanPlaceholderRe = regexp.MustCompile(`(?i)(example|placeholder|changeme|your[_-]|dummy|sample|test[_-]?key|xxxx|<[^>]+>|\$[A-Z_{])`)

	secScanRules = []secScanRule{
		{
			ID: "SEC-KEY-001", Category: "secret", Severity: "high", CWE: "CWE-798",
			Message: "private key material header detected (value omitted)",
			Re:      regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		},
		{
			ID: "SEC-KEY-002", Category: "secret", Severity: "high", CWE: "CWE-798",
			Message: "possible AWS access key ID detected (value omitted)",
			Re:      regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		},
		{
			ID: "SEC-KEY-003", Category: "secret", Severity: "high", CWE: "CWE-798",
			Message: "possible GitHub access token detected (value omitted)",
			Re:      regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{30,}\b`),
		},
		{
			ID: "SEC-KEY-004", Category: "secret", Severity: "high", CWE: "CWE-798",
			Message: "possible provider API key literal detected (value omitted)",
			Re:      regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{24,}\b`),
		},
		{
			ID: "SEC-KEY-005", Category: "secret", Severity: "medium", CWE: "CWE-798",
			Message: "hard-coded credential-like literal assignment (value omitted)",
			Re:      regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api_key|apikey|access_token)\b\s*[:=]\s*["'][^"'\s]{12,}["']`),
		},
		{
			ID: "SAST-EXEC-001", Category: "sast", Severity: "high", CWE: "CWE-78",
			Message: "shell command execution pattern; verify strict argument allow-listing and no shell interpolation",
			Re:      regexp.MustCompile(`(?:\bos\.system\s*\(|\bsubprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bchild_process\.exec\s*\(|exec\.Command\s*\(\s*"sh"\s*,\s*"-c")`),
			Exts:    map[string]bool{".py": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".go": true},
		},
		{
			ID: "SAST-EVAL-001", Category: "sast", Severity: "high", CWE: "CWE-95",
			Message: "dynamic code evaluation detected",
			Re:      regexp.MustCompile(`(?:\beval\s*\(|\bnew\s+Function\s*\()`),
			Exts:    map[string]bool{".py": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true},
		},
		{
			ID: "SAST-XSS-001", Category: "sast", Severity: "medium", CWE: "CWE-79",
			Message: "raw HTML sink detected; ensure content is sanitized or escaped",
			Re:      regexp.MustCompile(`(?:\.innerHTML\s*=|\bdangerouslySetInnerHTML\b)`),
			Exts:    map[string]bool{".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true},
		},
		{
			ID: "SAST-TLS-001", Category: "sast", Severity: "high", CWE: "CWE-295",
			Message: "TLS certificate verification disabled",
			Re:      regexp.MustCompile(`(?i)(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false)`),
			Exts:    map[string]bool{".go": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true},
		},
		{
			ID: "SAST-CRYPTO-001", Category: "sast", Severity: "medium", CWE: "CWE-327",
			Message: "weak hash algorithm (MD5/SHA-1) referenced; do not use for integrity or password security",
			Re:      regexp.MustCompile(`(?:crypto/md5|crypto/sha1|hashlib\.md5\s*\(|hashlib\.sha1\s*\()`),
			Exts:    map[string]bool{".go": true, ".py": true},
		},
		{
			ID: "SAST-PERM-001", Category: "sast", Severity: "medium", CWE: "CWE-732",
			Message: "world-writable/executable permission mask (777) detected",
			Re:      regexp.MustCompile(`\bchmod\s+(?:-R\s+)?0?777\b`),
			Exts:    map[string]bool{".sh": true, ".bash": true, ".py": true, ".go": true, ".js": true, ".ts": true},
		},
		{
			ID: "SAST-UNSAFE-001", Category: "sast", Severity: "low", CWE: "CWE-242",
			Message: "unsafe block present; confirm a SAFETY justification documents its invariants",
			Re:      regexp.MustCompile(`\bunsafe\s*\{`),
			Exts:    map[string]bool{".rs": true},
		},
	}

	secScanDepURLRe  = regexp.MustCompile(`(?i)(?:git\+http://|(?:^|["'\s])http://[^\s"']+)`)
	secScanNpmWildRe = regexp.MustCompile(`"[^"]+"\s*:\s*"(?:\*|latest)"`)
	secScanPyUnpinRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:>=|>|~=|$)`)
)

func init() {
	tools := []workspaceTool{{
		Name:     "sec_scan",
		PathArgs: []string{"path"},
		RootOK:   map[string]bool{"path": true},
		Desc: "Run an offline read-only security scan over workspace files: secret patterns (values always omitted), " +
			"common static-analysis risks across Go/Python/JS/TS/Rust/Shell, and dependency manifest pinning/transport " +
			"checks. Uses only list_files and read_file.",
		Params: Map{
			"type":                 "object",
			"additionalProperties": false,
			"properties": Map{
				"path":         Map{"type": "string", "maxLength": 1024, "description": "Folder relative to the workspace root; empty for the root."},
				"include_deps": Map{"type": "boolean", "description": "Check dependency manifests for unpinned or insecure HTTP specs (default true)."},
				"max_findings": Map{"type": "integer", "minimum": 1, "maximum": secScanMaxFindings, "description": "Most findings to return (default 50)."},
			},
		},
	}}
	gatewayToolNeeds["sec_scan"] = []string{"list_files", "read_file"}
	registerGatewayToolkit("sec-scan", secScanToolkitVersion, tools, map[string]gatewayToolHandler{"sec_scan": secScanTool})
	toolkitGates["sec-scan"] = func(g *Gateway) bool {
		return g.toolOffered(workspaceTools["list_files"]) && g.toolOffered(workspaceTools["read_file"])
	}
}

type secScanFinding struct {
	Rule     string `json:"rule"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	CWE      string `json:"cwe"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
}

func secScanTool(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	// SECURITY: re-validate every argument name and type (defence in depth after schema check, CWE-20).
	for k := range c.args {
		if k != "path" && k != "include_deps" && k != "max_findings" {
			return editErr("invalid_argument", "unknown argument "+safeField(k)+"; use path, include_deps and max_findings")
		}
	}
	folder, isText := c.args["path"].(string)
	if v, present := c.args["path"]; present && v != nil && !isText {
		return editErr("invalid_argument", "path must be a folder relative to the workspace root")
	}
	includeDeps := true
	if v, present := c.args["include_deps"]; present && v != nil {
		b, ok := v.(bool)
		if !ok {
			return editErr("invalid_argument", "include_deps must be a boolean")
		}
		includeDeps = b
	}
	limit := secScanDefaultLimit
	if v, present := c.args["max_findings"]; present && v != nil {
		f, ok := v.(float64)
		if !ok || f != float64(int(f)) || f < 1 || f > secScanMaxFindings {
			return editErr("invalid_argument", "max_findings must be a whole number from 1 to 100")
		}
		limit = int(f)
	}
	sub := editSub(g, c, "sec_scan")
	listArgs := Map{"recursive": true, "max_entries": float64(secScanMaxEntries)}
	if folder != "" {
		listArgs["path"] = folder
	}
	listed, e := sub("list_files", listArgs)
	if e != nil {
		if e.code == "tool_error" {
			return editErr("list_failed", "could not list workspace files; check the folder path")
		}
		return nil, false, e
	}
	rawEntries, _ := listed["entries"].([]any)
	files, presentSet, listTrunc := secScanSelectFiles(rawEntries)
	findings := make([]secScanFinding, 0)
	if includeDeps {
		findings = append(findings, secScanLockfileHints(presentSet)...)
	}
	scanned := 0
	truncated := listTrunc
	for _, p := range files {
		if scanned >= secScanMaxFiles || len(findings) >= limit {
			truncated = true
			break
		}
		got, err := sub("read_file", Map{"path": p, "length": float64(secScanMaxReadBytes)})
		if err != nil {
			continue
		}
		text, ok := got["text"].(string)
		if !ok || text == "" {
			continue
		}
		scanned++
		if eof, exists := got["eof"].(bool); exists && !eof {
			truncated = true
		}
		found := scanTextContent(p, text, includeDeps)
		for _, f := range found {
			if len(findings) >= limit {
				truncated = true
				break
			}
			findings = append(findings, f)
		}
	}
	return secScanReport(findings, scanned, truncated), false, nil
}

func secScanSelectFiles(entries []any) (files []string, present map[string]bool, truncated bool) {
	present = map[string]bool{}
	seen := map[string]bool{}
	for _, raw := range entries {
		m, _ := raw.(Map)
		p, _ := m["path"].(string)
		if !validToolPath(p, false) {
			continue
		}
		isDir, _ := m["is_dir"].(bool)
		if t, _ := m["type"].(string); t == "dir" || t == "directory" || t == "symlink" {
			continue
		}
		if isDir {
			continue
		}
		present[p] = true
		if secScanSkipped(p) || !secScanWanted(p) || seen[p] {
			continue
		}
		if len(files) >= secScanMaxFiles {
			truncated = true
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	sort.Strings(files)
	return files, present, truncated
}

func secScanSkipped(p string) bool {
	padded := "/" + strings.ToLower(p)
	for _, skip := range secScanSkipDirs {
		if strings.Contains(padded, skip) {
			return true
		}
	}
	return false
}

func secScanWanted(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if base == "package.json" || base == "cargo.toml" || base == "go.mod" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")) {
		return true
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	return secScanTextExts[strings.ToLower(filepath.Ext(p))]
}

func secScanLockfileHints(present map[string]bool) []secScanFinding {
	var out []secScanFinding
	var paths []string
	for p := range present {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if secScanSkipped(p) {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(p))
		join := func(name string) string {
			if dir == "." || dir == "" {
				return name
			}
			return dir + "/" + name
		}
		switch strings.ToLower(filepath.Base(p)) {
		case "package.json":
			if !present[join("package-lock.json")] && !present[join("pnpm-lock.yaml")] && !present[join("yarn.lock")] {
				out = append(out, secScanFinding{
					Rule: "DEP-LOCK-001", Category: "deps", Severity: "low", CWE: "CWE-1357",
					Path: p, Line: 1, Message: "package.json has no sibling lockfile (package-lock.json, pnpm-lock.yaml or yarn.lock)",
				})
			}
		case "cargo.toml":
			if !present[join("Cargo.lock")] {
				out = append(out, secScanFinding{
					Rule: "DEP-LOCK-001", Category: "deps", Severity: "low", CWE: "CWE-1357",
					Path: p, Line: 1, Message: "Cargo.toml has no sibling Cargo.lock",
				})
			}
		}
	}
	return out
}

// scanTextContent runs the offline secret, SAST and dependency rules on one file's text.
// SECURITY: never places matched source lines or secret values into any finding (CWE-532, CWE-798).
func scanTextContent(path, text string, includeDeps bool) []secScanFinding {
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	isReq := strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
	isManifest := base == "package.json" || base == "cargo.toml" || base == "go.mod" || isReq
	var out []secScanFinding
	for i, line := range strings.Split(text, "\n") {
		lineNo := i + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, r := range secScanRules {
			if len(r.Exts) > 0 && !r.Exts[ext] {
				continue
			}
			if !r.Re.MatchString(line) {
				continue
			}
			if r.ID == "SEC-KEY-005" && secScanPlaceholderRe.MatchString(line) {
				continue
			}
			out = append(out, secScanFinding{
				Rule: r.ID, Category: r.Category, Severity: r.Severity, CWE: r.CWE,
				Path: path, Line: lineNo, Message: r.Message,
			})
		}
		if includeDeps && isManifest {
			if secScanDepURLRe.MatchString(trimmed) && !strings.Contains(trimmed, "127.0.0.1") && !strings.Contains(trimmed, "localhost") {
				out = append(out, secScanFinding{
					Rule: "DEP-HTTP-001", Category: "deps", Severity: "high", CWE: "CWE-494",
					Path: path, Line: lineNo, Message: "plain http:// dependency or source URL detected; use pinned https://",
				})
			}
			if base == "package.json" && secScanNpmWildRe.MatchString(trimmed) {
				out = append(out, secScanFinding{
					Rule: "DEP-PIN-001", Category: "deps", Severity: "medium", CWE: "CWE-1104",
					Path: path, Line: lineNo, Message: "unpinned npm dependency version (* or latest)",
				})
			}
			if isReq && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "-") && !strings.Contains(trimmed, "==") && secScanPyUnpinRe.MatchString(trimmed) {
				out = append(out, secScanFinding{
					Rule: "DEP-PIN-001", Category: "deps", Severity: "medium", CWE: "CWE-1104",
					Path: path, Line: lineNo, Message: "Python requirement is not exact-pinned with ==",
				})
			}
		}
	}
	return out
}

func secScanReport(findings []secScanFinding, scanned int, truncated bool) Map {
	sevCounts := Map{"high": 0, "medium": 0, "low": 0}
	catCounts := Map{"secret": 0, "sast": 0, "deps": 0}
	list := make([]any, 0, len(findings))
	for _, f := range findings {
		if c, ok := sevCounts[f.Severity].(int); ok {
			sevCounts[f.Severity] = c + 1
		}
		if c, ok := catCounts[f.Category].(int); ok {
			catCounts[f.Category] = c + 1
		}
		list = append(list, Map{
			"rule": f.Rule, "category": f.Category, "severity": f.Severity,
			"cwe": f.CWE, "path": f.Path, "line": f.Line, "message": f.Message,
		})
	}
	return Map{
		"count":         len(list),
		"files_scanned": scanned,
		"truncated":     truncated,
		"findings":      list,
		"summary":       Map{"severity": sevCounts, "category": catCounts},
	}
}
