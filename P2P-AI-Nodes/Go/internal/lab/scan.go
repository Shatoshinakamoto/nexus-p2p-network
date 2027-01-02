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
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

// rule is one line pattern.
type rule struct {
	id, sev, cwe, msg string
	re                *regexp.Regexp
	secret            bool
	// langs limits the rule to files of these languages; nil: every scanned file.
	langs []string
}

// File name endings per language, so a rule for one language does not fire on another (one Python eval() used to be
// reported twice, as Python and as JavaScript).
var (
	langPy = []string{".py"}
	langJS = []string{".js", ".ts", ".tsx", ".jsx"}
	langGo = []string{".go"}
)

// covers reports whether r is meant for a file with this lower-case name ending.
func (r rule) covers(ext string) bool { return r.langs == nil || slices.Contains(r.langs, ext) }

// rules is the native rule set. Kept deliberately small and precise; each cites a CWE.
var rules = []rule{
	{"py-eval-exec", "error", "CWE-95", "Dynamic code execution from a string (eval/exec).", regexp.MustCompile(`\b(eval|exec)\s*\(`), false, langPy},
	{"py-subprocess-shell", "error", "CWE-78", "Shell command built as a string (shell=True).", regexp.MustCompile(`shell\s*=\s*True`), false, langPy},
	{"py-yaml-load", "warning", "CWE-20", "yaml.load without SafeLoader deserializes arbitrary objects.", regexp.MustCompile(`yaml\.load\s*\((?:[^)]*)\)`), false, langPy},
	{"py-pickle-loads", "warning", "CWE-502", "pickle.loads on untrusted data runs arbitrary code.", regexp.MustCompile(`pickle\.loads?\s*\(`), false, langPy},
	{"js-eval", "error", "CWE-95", "eval() of a string.", regexp.MustCompile(`\beval\s*\(`), false, langJS},
	{"js-innerhtml", "warning", "CWE-79", "Assignment to innerHTML can introduce XSS.", regexp.MustCompile(`\.innerHTML\s*=`), false, langJS},
	{"js-child-process", "warning", "CWE-78", "child_process exec with a string command.", regexp.MustCompile(`child_process[\s\S]{0,40}?\bexec\s*\(`), false, langJS},
	{"go-exec-sh", "warning", "CWE-78", `exec.Command("sh"/"bash", "-c", ...) runs a shell.`, regexp.MustCompile(`exec\.Command\(\s*"(?:/bin/)?(?:sh|bash)"`), false, langGo},
	{"sql-concat", "warning", "CWE-89", "SQL statement built by string concatenation.", regexp.MustCompile(`(?i)(select|insert|update|delete)\s.*["'` + "`" + `]\s*\+`), false, nil},
	{"weak-hash-md5", "warning", "CWE-328", "MD5 is not safe for security use.", regexp.MustCompile(`(?i)\bmd5\b`), false, nil},
	{"weak-hash-sha1", "warning", "CWE-328", "SHA-1 is not safe for security use.", regexp.MustCompile(`(?i)\bsha1\b`), false, nil},
	{"tls-insecure", "error", "CWE-295", "TLS certificate verification disabled.", regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false`), false, nil},
	{"secret-aws", "error", "CWE-798", "Possible hard-coded AWS access key id.", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), true, nil},
	{"secret-private-key", "error", "CWE-798", "Private key material in the source.", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`), true, nil},
	{"secret-generic", "warning", "CWE-798", "Possible hard-coded credential.", regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"']{6,}["']`), true, nil},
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

// scanTree walks target and adds the file count, the native findings (at most max in all) and the files it left out to
// rep. A folder of skipDir is one entry, whatever it holds. A link and a file of another type are not "left out": the
// first is outside the target, the second is not source.
func scanTree(cat *auditplan.Catalog, target string, max int, rep *Report) {
	perRule := map[string]int{}
	_ = filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		// Report names use "/" on every system, as the tool findings do (lab.go): filepath.Rel gives "\\" on Windows.
		rel := filepath.ToSlash(relOrDot(target, path))
		if err != nil {
			rep.skip(rel, "cannot be read")
			return nil
		}
		if info.IsDir() {
			if skipDir[info.Name()] && path != target {
				// SECURITY: such a name is no proof of what is inside (a build folder may hold own source), so the
				// reader learns that nobody looked (CWE-754).
				rep.skip(rel+"/", "a folder with this name usually holds dependencies, build output or version data; nothing in it was read")
				return filepath.SkipDir
			}
			return nil
		}
		// SECURITY: never follow a symlink (CWE-59); scan regular files only.
		if !info.Mode().IsRegular() {
			return nil
		}
		own := scanExt[strings.ToLower(filepath.Ext(path))]
		extra := cat.RulesFor(filepath.ToSlash(rel))
		// The catalogue's rules for keys apply to every file; alone they are no reason to read data files.
		if !own && !namesFile(extra) {
			return nil
		}
		// SECURITY: the bounds stay (CWE-770), but the reader learns that the rest was not looked at (CWE-754).
		if len(rep.Findings) >= max {
			rep.skip(rel, "this file and all after it: the limit of findings was reached")
			return filepath.SkipAll
		}
		if rep.Files >= maxScanFiles {
			rep.skip(rel, "this file and all after it: the limit of files was reached")
			return filepath.SkipAll
		}
		if info.Size() > maxFileBytes {
			rep.skip(rel, "larger than 2 MiB")
			return nil
		}
		fnd, reason := scanFile(path, filepath.ToSlash(rel), max-len(rep.Findings), own, extra, perRule)
		rep.Findings = append(rep.Findings, fnd...)
		if reason != "" {
			rep.skip(rel, reason)
			return nil
		}
		rep.Files++
		return nil
	})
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
// and extra, the catalogue rules that fit the file. perRule counts catalogue findings over the whole tree. The second
// value is "" when the whole file was read, else why the rest was not.
func scanFile(path, rel string, budget int, own bool, extra []*auditplan.Rule, perRule map[string]int) ([]Finding, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "cannot be read"
	}
	defer f.Close()
	var out []Finding
	// SECURITY: a file is at most maxFileBytes, so with this buffer no single line can end the scan early and hide what
	// follows it (CWE-754). The reader is bounded too, because the file may grow after its size was checked (CWE-367).
	sc := bufio.NewScanner(io.LimitReader(f, maxFileBytes+1))
	sc.Buffer(make([]byte, 0, 64<<10), maxFileBytes+2)
	ln, ext := 0, strings.ToLower(filepath.Ext(rel))
	for sc.Scan() {
		if len(out) >= budget {
			return out, "only in part: the limit of findings was reached"
		}
		ln++
		line := sc.Text()
		seen := map[string]bool{}
		for _, r := range rules {
			if own && r.covers(ext) && r.re.MatchString(line) {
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
	if sc.Err() != nil {
		return out, "only in part: reading stopped with an error"
	}
	return out, ""
}
