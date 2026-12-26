package lab

// scan.go -- the native static checks of the lab engine (ADR-063). Each rule is an RE2 pattern over
// one source line, so a hostile target cannot cause catastrophic backtracking (CWE-1333). The rules
// are a small, auditable set that points at classic weaknesses; they are a first pass, not a
// substitute for a full SAST tool (the external scanners cover more when present).
//
// Since 2026-12-26 the rules of the shared audit catalogue (package auditplan, AUDIT-SEC-12) run as well, so contracts,
// kernel drivers, firmware, hardware, mobile and infrastructure files get a first result too. Where a line already has a
// finding with the same CWE, it is not reported twice.
//
// Security: files are read with a size cap (CWE-400); only regular files under a fixed extension
// set are scanned; symlinks are not followed out of the tree (filepath.Walk does not descend into
// symlinked directories and we skip symlink files). Secret matches are flagged so the report
// redacts their evidence (CWE-532).

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

// rule is one line pattern.
type rule struct {
	id, sev, cwe, msg string
	re                *regexp.Regexp
	secret            bool
}

// rules is the native rule set. Kept deliberately small and precise; each cites a CWE.
var rules = []rule{
	{"py-eval-exec", "error", "CWE-95", "Dynamic code execution from a string (eval/exec).", regexp.MustCompile(`\b(eval|exec)\s*\(`), false},
	{"py-subprocess-shell", "error", "CWE-78", "Shell command built as a string (shell=True).", regexp.MustCompile(`shell\s*=\s*True`), false},
	{"py-yaml-load", "warning", "CWE-20", "yaml.load without SafeLoader deserializes arbitrary objects.", regexp.MustCompile(`yaml\.load\s*\((?:[^)]*)\)`), false},
	{"py-pickle-loads", "warning", "CWE-502", "pickle.loads on untrusted data runs arbitrary code.", regexp.MustCompile(`pickle\.loads?\s*\(`), false},
	{"js-eval", "error", "CWE-95", "eval() of a string.", regexp.MustCompile(`\beval\s*\(`), false},
	{"js-innerhtml", "warning", "CWE-79", "Assignment to innerHTML can introduce XSS.", regexp.MustCompile(`\.innerHTML\s*=`), false},
	{"js-child-process", "warning", "CWE-78", "child_process exec with a string command.", regexp.MustCompile(`child_process[\s\S]{0,40}?\bexec\s*\(`), false},
	{"go-exec-sh", "warning", "CWE-78", `exec.Command("sh"/"bash", "-c", ...) runs a shell.`, regexp.MustCompile(`exec\.Command\(\s*"(?:/bin/)?(?:sh|bash)"`), false},
	{"sql-concat", "warning", "CWE-89", "SQL statement built by string concatenation.", regexp.MustCompile(`(?i)(select|insert|update|delete)\s.*["'` + "`" + `]\s*\+`), false},
	{"weak-hash-md5", "warning", "CWE-328", "MD5 is not safe for security use.", regexp.MustCompile(`(?i)\bmd5\b`), false},
	{"weak-hash-sha1", "warning", "CWE-328", "SHA-1 is not safe for security use.", regexp.MustCompile(`(?i)\bsha1\b`), false},
	{"tls-insecure", "error", "CWE-295", "TLS certificate verification disabled.", regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false`), false},
	{"secret-aws", "error", "CWE-798", "Possible hard-coded AWS access key id.", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), true},
	{"secret-private-key", "error", "CWE-798", "Private key material in the source.", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`), true},
	{"secret-generic", "warning", "CWE-798", "Possible hard-coded credential.", regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"']{6,}["']`), true},
}

// scannable file extensions of the rules above; the catalogue rules name their own.
var scanExt = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".tsx": true, ".jsx": true, ".go": true, ".rb": true, ".php": true,
	".java": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".sh": true, ".rs": true, ".yaml": true,
	".yml": true, ".json": true, ".env": true, ".cfg": true, ".ini": true, ".tf": true, ".sql": true, ".pem": true, ".key": true, ".toml": true,
}

// skipDir names directories that hold dependencies or VCS data, not the person's own source.
var skipDir = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"target": true, "dist": true, "build": true, "__pycache__": true}

// scanTree walks target and returns the file count and the native findings (capped at max).
func scanTree(cat *auditplan.Catalog, target string, max int) (int, []Finding) {
	var files int
	perRule := map[string]int{}
	var out []Finding
	_ = filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		if err != nil || len(out) >= max || files >= maxScanFiles {
			if files >= maxScanFiles || len(out) >= max {
				return filepath.SkipAll
			}
			return nil
		}
		if info.IsDir() {
			if skipDir[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		// SECURITY: never follow a symlink (CWE-59); scan regular files only.
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > maxFileBytes {
			return nil
		}
		rel := filepath.ToSlash(relOrDot(target, path))
		own := scanExt[strings.ToLower(filepath.Ext(path))]
		extra := cat.RulesFor(rel)
		// The catalogue's rules for keys apply to every file; alone they are no reason to read data files.
		if !own && !namesFile(extra) {
			return nil
		}
		files++
		out = append(out, scanFile(path, rel, max-len(out), own, extra, perRule)...)
		return nil
	})
	return files, out
}

// maxPerCatalogRule bounds the findings of one catalogue rule, so that a noisy one cannot hide the others (CWE-770).
const maxPerCatalogRule = 100

// namesFile reports whether a rule in rs was written for this kind of file (not only for every file, "*").
func namesFile(rs []*auditplan.Rule) bool {
	for _, r := range rs {
		if len(r.Exts) != 1 || r.Exts[0] != "*" {
			return true
		}
	}
	return false
}

// scanFile reads one file line by line and applies the rules, up to budget findings: the ones above when own is true,
// and extra, the catalogue rules that fit the file. perRule counts catalogue findings over the whole tree.
func scanFile(path, rel string, budget int, own bool, extra []*auditplan.Rule, perRule map[string]int) []Finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	ln := 0
	for sc.Scan() && len(out) < budget {
		ln++
		line := sc.Text()
		seen := map[string]bool{}
		for _, r := range rules {
			if own && r.re.MatchString(line) {
				seen[r.cwe] = true
				out = append(out, Finding{RuleID: r.id, Severity: r.sev, CWE: r.cwe, Message: r.msg,
					File: rel, Line: ln, Evidence: strings.TrimSpace(line), Source: "p2plab", Secret: r.secret})
				if len(out) >= budget {
					break
				}
			}
		}
		for _, r := range extra {
			if len(out) >= budget {
				break
			}
			if perRule[r.ID] >= maxPerCatalogRule || seen[r.CWE] || !r.Hits(rel, line) {
				continue
			}
			seen[r.CWE] = true
			perRule[r.ID]++
			// SECURITY: rules about credentials (CWE-321, CWE-798) have their evidence removed from every report (CWE-532).
			secret := r.CWE == "CWE-321" || r.CWE == "CWE-798"
			out = append(out, Finding{RuleID: r.ID, Severity: r.Level, CWE: r.CWE, Message: r.Message, File: rel, Line: ln,
				Evidence: strings.TrimSpace(line), Source: "p2plab", Secret: secret})
		}
	}
	return out
}
