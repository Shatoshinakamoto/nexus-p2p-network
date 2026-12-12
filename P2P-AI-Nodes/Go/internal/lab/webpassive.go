package lab

// webpassive.go -- the built-in passive web checks of the offline lab (tool id "p2plab-web"; B5 part 2 of the
// tool-integrations plan, 2026-12-12; docs/features/recorded-capture-replica.md, "Passive web checks").
//
// What: when a lab input is a HAR recording of the person's own web app, these checks read the recorded responses
// (through labreplica.Load, the same hardened loader the replica uses) and report missing or weak security headers,
// cookie flags, permissive CORS, verbose error pages, credentials in URL parameter names, mixed content, directory
// listings and sensitive files that were served. Nothing is sent anywhere and nothing is executed: the checks are
// pure functions over recorded data, so they need no approval and run in the static phase.
//
// Inputs and trust boundaries: the HAR file is untrusted. labreplica.Load caps its size, entries and bodies, keeps
// one origin, drops request headers and cookies, and replaces Set-Cookie values with REDACTED before this file sees
// anything (CWE-400, CWE-522). Evidence here holds only methods, paths, header names, cookie names and flags, host
// names and the kind of an error marker: never query values, cookie values or body text (CWE-200, CWE-532).
//
// Security controls: RE2 expressions only (linear time, CWE-1333); bodies are scanned up to maxPassiveScan bytes
// (CWE-400); findings are grouped per rule with a bounded example list (CWE-770); all text that reaches the report
// is escaped by the report writer (report.go).
//
// Dependencies: Go standard library and internal/labreplica (our own HAR loader).

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labreplica"
)

const (
	// maxPassiveScan bounds how much of one response body the body checks read.
	maxPassiveScan = 64 << 10
	// maxPassiveExamples bounds the example paths kept per finding.
	maxPassiveExamples = 5
	// maxCaptures bounds how many HAR files one lab reads (each up to labreplica.DefaultMaxBytes).
	maxCaptures = 4
)

var (
	// Verbose error markers in 5xx bodies, by kind. The kind is reported, never the matched text (CWE-209).
	reErrorMarkers = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"Python traceback", regexp.MustCompile(`Traceback \(most recent call last\)`)},
		{"Java stack trace", regexp.MustCompile(`(?m)^\s*at [a-zA-Z_$][\w$.]*\([\w$]*\.java:\d+\)`)},
		{"Go panic", regexp.MustCompile(`(?m)^(panic: |goroutine \d+ \[)`)},
		{".NET exception", regexp.MustCompile(`System\.[A-Za-z.]+Exception|Server Error in '/' Application`)},
		{"PHP error", regexp.MustCompile(`(?i)<b>(Fatal error|Warning|Parse error)</b>:.* on line <b>\d+</b>`)},
		{"Node.js stack trace", regexp.MustCompile(`(?m)^\s*at .+ \(.+\.(js|mjs|cjs|ts):\d+:\d+\)`)},
		{"Ruby stack trace", regexp.MustCompile(`(?m)\.rb:\d+:in [` + "`" + `']`)},
		{"SQL error", regexp.MustCompile(`(?i)(You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|PG::[A-Za-z]+Error|SQLite3::|sqlite3\.OperationalError)`)},
	}
	// Query parameter names that carry credentials (CWE-598). Names only: values are never read here.
	reSecretParam = regexp.MustCompile(`^(?i)(access_?token|refresh_?token|id_?token|token|api_?key|apikey|key|secret|client_?secret|password|passwd|pwd|pass|session|sessionid|sid|auth|authorization|jwt|signature|sig)$`)
	// Mixed content: an https page that loads or links a plain-http resource (CWE-319). Only the host is kept.
	reMixed = regexp.MustCompile(`(?i)(?:src|href|action|data)\s*=\s*["']http://([a-z0-9.-]{1,253}(?::[0-9]{1,5})?)`)
	// Version numbers in Server / X-Powered-By (CWE-200).
	reVersion = regexp.MustCompile(`[0-9]+\.[0-9]+`)
	// Paths of files that should never be served (CWE-538). Matched on the path only.
	reSensitivePath = regexp.MustCompile(`(?i)(/\.git(/|$)|/\.svn(/|$)|/\.env$|/\.htpasswd$|/\.DS_Store$|\.(bak|old|orig|swp|sql|sqlite|db)$|/phpinfo\.php$|/server-status$|/web\.config$|/wp-config\.php)`)
	reDirListing    = regexp.MustCompile(`(?i)<title>\s*Index of /`)
)

// passiveGroup collects one rule's hits so each rule becomes one finding with a few examples.
type passiveGroup struct {
	sev, cwe, msg string
	count         int
	examples      []string
	seen          map[string]bool
}

type passiveSet struct {
	file   string
	groups map[string]*passiveGroup
	order  []string
}

func (s *passiveSet) add(rule, sev, cwe, msg, example string) {
	g := s.groups[rule]
	if g == nil {
		g = &passiveGroup{sev: sev, cwe: cwe, msg: msg, seen: map[string]bool{}}
		s.groups[rule] = g
		s.order = append(s.order, rule)
	}
	if g.seen[example] {
		return
	}
	g.seen[example] = true
	g.count++
	if len(g.examples) < maxPassiveExamples {
		g.examples = append(g.examples, example)
	}
}

func (s *passiveSet) findings() []Finding {
	var out []Finding
	for _, rule := range s.order {
		g := s.groups[rule]
		ev := strings.Join(g.examples, "; ")
		if g.count > len(g.examples) {
			ev += fmt.Sprintf("; and %d more", g.count-len(g.examples))
		}
		out = append(out, Finding{RuleID: rule, Severity: g.sev, CWE: g.cwe, Message: g.msg, File: s.file,
			Evidence: ev, Source: "p2plab-web"})
	}
	return out
}

// header returns the values of a response header (case-insensitive name).
func header(r labreplica.Response, name string) []string {
	var v []string
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			v = append(v, h.Value)
		}
	}
	return v
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func isHTML(r labreplica.Response) bool {
	return strings.Contains(strings.ToLower(first(header(r, "Content-Type"))), "text/html")
}

// cspDirective returns the source list of one CSP directive ("" when absent; ok reports presence).
func cspDirective(csp, name string) (string, bool) {
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(strings.TrimSpace(d))
		if len(f) > 0 && strings.EqualFold(f[0], name) {
			return strings.ToLower(strings.Join(f[1:], " ")), true
		}
	}
	return "", false
}

// PassiveWebChecks runs the passive checks over one validated capture. file is the capture's path relative to
// the target (used as the finding's file). It never returns query values, cookie values or body text.
func PassiveWebChecks(c *labreplica.Capture, file string) []Finding {
	s := &passiveSet{file: file, groups: map[string]*passiveGroup{}}
	for _, e := range c.Entries {
		r := e.Response
		where := e.Method + " " + e.Path
		ok := r.Status >= 200 && r.Status < 400
		page := ok && isHTML(r)

		if page {
			csp := strings.Join(header(r, "Content-Security-Policy"), "; ")
			if csp == "" {
				s.add("web-no-csp", "warning", "CWE-693", "HTML page served without a Content-Security-Policy header: an injected script runs with the page's full rights.", where)
			} else {
				script, has := cspDirective(csp, "script-src")
				if !has {
					script, _ = cspDirective(csp, "default-src")
				}
				switch {
				case strings.Contains(script, "'unsafe-inline'") && !strings.Contains(script, "'nonce-") && !strings.Contains(script, "'sha"):
					s.add("web-csp-unsafe-inline", "warning", "CWE-693", "Content-Security-Policy allows 'unsafe-inline' scripts, which removes most of its protection against XSS.", where)
				case strings.Contains(script, "'unsafe-eval'"):
					s.add("web-csp-unsafe-eval", "note", "CWE-693", "Content-Security-Policy allows 'unsafe-eval' (eval and new Function).", where)
				}
				for _, src := range strings.Fields(script) {
					if src == "*" || src == "http:" || src == "https:" || src == "data:" {
						s.add("web-csp-wildcard-script", "warning", "CWE-693", "Content-Security-Policy lets scripts load from any host or from data: URLs.", where+" ("+src+")")
						break
					}
				}
			}
			if _, fa := cspDirective(csp, "frame-ancestors"); !fa && len(header(r, "X-Frame-Options")) == 0 {
				s.add("web-no-clickjacking-protection", "warning", "CWE-1021", "HTML page can be framed by any site (no X-Frame-Options and no CSP frame-ancestors): clickjacking.", where)
			}
			if len(header(r, "Referrer-Policy")) == 0 {
				s.add("web-no-referrer-policy", "note", "CWE-200", "No Referrer-Policy header: full URLs (with their parameters) may be sent to other sites.", where)
			}
			if e.HTTPS && len(header(r, "Strict-Transport-Security")) == 0 {
				s.add("web-no-hsts", "warning", "CWE-319", "HTTPS page without Strict-Transport-Security: a first visit over plain HTTP can be downgraded.", where)
			}
			if e.HTTPS {
				body := r.Body
				if len(body) > maxPassiveScan {
					body = body[:maxPassiveScan]
				}
				for _, m := range reMixed.FindAllSubmatch(body, 20) {
					host := strings.ToLower(string(m[1]))
					if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.") {
						continue
					}
					s.add("web-mixed-content", "warning", "CWE-319", "HTTPS page references a plain-HTTP resource (mixed content).", where+" -> http://"+host)
				}
			}
			if reDirListing.Match(prefix(r.Body)) {
				s.add("web-directory-listing", "warning", "CWE-548", "The server shows a directory listing.", where)
			}
		}
		if ok && !strings.EqualFold(first(header(r, "X-Content-Type-Options")), "nosniff") {
			ct := strings.ToLower(first(header(r, "Content-Type")))
			if strings.Contains(ct, "html") || strings.Contains(ct, "javascript") || strings.Contains(ct, "json") {
				s.add("web-no-nosniff", "note", "CWE-693", "Response without X-Content-Type-Options: nosniff; browsers may guess another content type.", where)
			}
		}
		for _, hn := range []string{"Server", "X-Powered-By"} {
			for _, v := range header(r, hn) {
				if reVersion.MatchString(v) {
					s.add("web-version-disclosure", "note", "CWE-200", "A response header reveals software and version numbers, which helps match known CVEs.", hn+" on "+where)
				}
			}
		}
		for _, sc := range header(r, "Set-Cookie") {
			name, attrs := cookieAttrs(sc)
			if name == "" {
				continue
			}
			if e.HTTPS && !attrs["secure"] {
				s.add("web-cookie-no-secure", "warning", "CWE-614", "Cookie set over HTTPS without the Secure flag: it can be sent over plain HTTP.", "cookie "+name+" at "+where)
			}
			if !attrs["httponly"] {
				s.add("web-cookie-no-httponly", "warning", "CWE-1004", "Cookie without HttpOnly: page scripts (and an XSS) can read it.", "cookie "+name+" at "+where)
			}
			ss := attrs["samesite=lax"] || attrs["samesite=strict"] || (attrs["samesite=none"] && attrs["secure"])
			if !ss {
				s.add("web-cookie-samesite", "note", "CWE-1275", "Cookie without SameSite=Lax/Strict (or SameSite=None without Secure): cross-site requests send it.", "cookie "+name+" at "+where)
			}
		}
		acao := first(header(r, "Access-Control-Allow-Origin"))
		cred := strings.EqualFold(strings.TrimSpace(first(header(r, "Access-Control-Allow-Credentials"))), "true")
		switch {
		case acao == "*" && cred:
			s.add("web-cors-wildcard-credentials", "error", "CWE-942", "CORS allows any origin together with credentials.", where)
		case strings.EqualFold(acao, "null"):
			s.add("web-cors-null-origin", "warning", "CWE-942", "CORS allows the origin \"null\" (sandboxed frames and local files can read responses).", where)
		}
		if r.Status >= 500 {
			b := prefix(r.Body)
			for _, m := range reErrorMarkers {
				if m.re.Match(b) {
					s.add("web-verbose-error", "warning", "CWE-209", "An error page shows internal details (stack trace or database error).", fmt.Sprintf("HTTP %d at %s: %s", r.Status, where, m.kind))
					break
				}
			}
		}
		if e.Query != "" {
			for _, kv := range strings.Split(e.Query, "&") {
				name := kv
				if i := strings.IndexByte(kv, '='); i >= 0 {
					name = kv[:i]
				}
				if reSecretParam.MatchString(name) {
					// SECURITY: the parameter name only, never its value (CWE-532).
					s.add("web-credential-in-url", "warning", "CWE-598", "A credential-like value travels in the URL query, where logs, history and Referer headers keep it.", "parameter "+name+" at "+where)
				}
			}
		}
		if ok && reSensitivePath.MatchString(e.Path) {
			s.add("web-sensitive-file", "warning", "CWE-538", "A file that should not be public was served.", where)
		}
	}
	return s.findings()
}

func prefix(b []byte) []byte {
	if len(b) > maxPassiveScan {
		return b[:maxPassiveScan]
	}
	return b
}

// cookieAttrs splits a (redacted) Set-Cookie value into its name and lower-cased attributes.
func cookieAttrs(v string) (string, map[string]bool) {
	parts := strings.Split(v, ";")
	name, _, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if !ok || name == "" || len(name) > 64 {
		return "", nil
	}
	attrs := map[string]bool{}
	for _, a := range parts[1:] {
		a = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(a), " ", ""))
		if k, _, _ := strings.Cut(a, "="); k == "secure" || k == "httponly" {
			attrs[k] = true
		} else if k == "samesite" {
			attrs[a] = true
		}
	}
	return name, attrs
}

// loadCapture reads one HAR file with the replica's limits. The file must be a regular file inside the target
// (the profiler found it by walking the target and skipped symlinks).
func loadCapture(path string) (*labreplica.Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the capture")
	}
	defer f.Close()
	return labreplica.Load(f, labreplica.Options{})
}

// passiveFromCaptures runs the passive checks over every capture the profiler found. Problems are short reasons
// (a capture that is not a HAR file is reported, never fatal).
func passiveFromCaptures(target string, captures []string) ([]Finding, []string) {
	var out []Finding
	var probs []string
	sorted := append([]string(nil), captures...)
	sort.Strings(sorted)
	for _, p := range sorted {
		rel := relToTarget(target, p)
		c, err := loadCapture(p)
		if err != nil {
			probs = append(probs, rel+": "+err.Error())
			continue
		}
		out = append(out, PassiveWebChecks(c, rel)...)
	}
	return out, probs
}
