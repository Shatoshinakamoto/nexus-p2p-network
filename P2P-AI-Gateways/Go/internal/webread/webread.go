// Package webread holds the parts of web research that need no network: a site's robots.txt, the choice of the pages of a
// site, the proof that a quote is on a page, and the difference between two versions of a page.
//
// Purpose: the gateway's web jobs (internal/gateway/web_jobs.go, docs/features/web-research.md; DSV-22 to DSV-26). Pages are
// fetched by nodes; this package only reads what they sent.
//
// Inputs / trust boundary: every text comes from the internet or from a model and is UNTRUSTED.
//
// Security controls:
//   - Bounded in every direction: lines, rules, addresses and text have limits; one pass, no recursion and no regular
//     expression over foreign text (CWE-400, CWE-1333).
//   - Sitemaps are scanned for their addresses, not parsed as XML, so there are no entities to expand (CWE-611, CWE-776).
//   - An address is taken only when it is http or https, on the asked host, without a user name (CWE-918). The fetching node
//     checks every address again.
//   - A quote counts only when its words are on the page in the same order (CWE-345): a model cannot invent a source.
//
// Dependencies: Go standard library only.
package webread

import (
	"encoding/json"
	"html"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxRules    = 2000
	maxPattern  = 1024
	maxSitemaps = 20
	maxStars    = 8   // "*" of one rule that are read
	maxWild     = 400 // rules with a "*"; both limits bound the time for one address (CWE-407)
	// MaxDelay is the longest pause a robots.txt can ask for; a site that asks for more is read at this pace.
	MaxDelay = 60 * time.Second
)

// Robots are the rules of one site for one program name (RFC 9309).
type Robots struct {
	rules    []rule
	wild     int           // rules with a "*"
	Delay    time.Duration // "Crawl-delay", not in the RFC but widely used; 0 when absent
	Sitemaps []string
}

// rule is one line, cut at its stars when it is read, so that an address is compared without work on the rule.
type rule struct {
	parts []string // the first is the beginning of the path; the others follow in this order
	end   bool     // the last part is the end of the path
	size  int      // length of the line: the longest that fits decides
	allow bool
}

// newRule reads a pattern: a beginning, with "*" for anything and "$" for the end. ok is false when the rule is left out.
//
// SECURITY: a site chooses its rules, so their stars have a limit (CWE-407). What is beyond it makes the rules stricter,
// never looser: a "disallow" is cut there and forbids more, an "allow" is left out.
func newRule(pattern string, allow bool, stars int) (r rule, ok bool) {
	p, end := strings.CutSuffix(pattern, "$")
	for strings.Contains(p, "**") {
		p = strings.ReplaceAll(p, "**", "*")
	}
	r = rule{strings.Split(p, "*"), end, len(pattern), allow}
	if len(r.parts)-1 > stars {
		if allow {
			return r, false
		}
		r.parts, r.end = r.parts[:stars+1], false
	}
	return r, true
}

// AllowAll is a site without rules, and DenyAll one whose rules cannot be read (RFC 9309, 2.3.1.4).
var (
	AllowAll = &Robots{}
	DenyAll  = &Robots{rules: []rule{{parts: []string{"/"}, size: 1}}}
)

// ParseRobots reads the group for agent (a lower-case product name), else the group for "*".
func ParseRobots(text, agent string) *Robots {
	mine, all := &Robots{}, &Robots{}
	var sitemaps []string
	var group []*Robots // what the current group applies to
	named, starting := false, true
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		key, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		if len(val) > maxPattern {
			continue
		}
		switch key {
		case "user-agent":
			if !starting { // the first agent line after rules begins a new group
				group, starting = nil, true
			}
			switch v := strings.ToLower(val); {
			case v == "*":
				group = append(group, all)
			case v == agent:
				group, named = append(group, mine), true
			}
		case "allow", "disallow":
			starting = false
			for _, r := range group {
				if val == "" || len(r.rules) >= maxRules { // an empty rule says nothing
					continue
				}
				stars := maxStars
				if r.wild >= maxWild {
					stars = 0
				}
				if x, ok := newRule(val, key == "allow", stars); ok {
					r.rules = append(r.rules, x)
					if len(x.parts) > 1 {
						r.wild++
					}
				}
			}
		case "crawl-delay":
			starting = false
			if s, err := strconv.ParseFloat(val, 64); err == nil && s > 0 {
				d := MaxDelay
				if s < MaxDelay.Seconds() {
					d = time.Duration(s * float64(time.Second))
				}
				for _, r := range group {
					r.Delay = d
				}
			}
		case "sitemap":
			if len(sitemaps) < maxSitemaps {
				sitemaps = append(sitemaps, val)
			}
		}
	}
	out := all
	if named {
		out = mine
	}
	out.Sitemaps = sitemaps
	return out
}

// Allowed says whether the rules let u be read: the longest rule that fits decides, and "allow" wins a tie.
func (r *Robots) Allowed(u *url.URL) bool {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	best, allow := -1, true
	for _, x := range r.rules {
		if (x.size > best || x.size == best && x.allow) && x.fits(p) {
			best, allow = x.size, x.allow
		}
	}
	return allow
}

// fits matches a path against a rule.
func (r rule) fits(p string) bool {
	p, ok := strings.CutPrefix(p, r.parts[0])
	if !ok {
		return false
	}
	for i, s := range r.parts[1:] {
		if r.end && i == len(r.parts)-2 {
			return strings.HasSuffix(p, s)
		}
		k := strings.Index(p, s) // the first place is always the best one, so there is no going back (CWE-1333)
		if k < 0 {
			return false
		}
		p = p[k+len(s):]
	}
	return !r.end || p == ""
}

// Sitemap lists the addresses in a sitemap. nested is true when they are sitemaps themselves. A plain text sitemap has one
// address a line.
func Sitemap(text string, max int) (urls []string, nested bool) {
	nested = strings.Contains(text, "<sitemapindex")
	add := func(s string) {
		if s = strings.TrimSpace(html.UnescapeString(strings.TrimSpace(s))); s != "" && len(s) <= 2048 && len(urls) < max {
			urls = append(urls, s)
		}
	}
	if !strings.Contains(text, "<loc>") {
		for line := range strings.Lines(text) {
			if s := strings.TrimSpace(line); strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
				add(s)
			}
		}
		return urls, nested
	}
	for len(urls) < max {
		_, rest, ok := strings.Cut(text, "<loc>")
		loc, rest, ok2 := strings.Cut(rest, "</loc>")
		if !ok || !ok2 {
			break
		}
		add(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(loc), "<![CDATA["), "]]>"))
		text = rest
	}
	return urls, nested
}

// Scope is the part of a site that a job may read.
type Scope struct {
	Host    string   // the exact host, lower case
	Include []string // beginnings of paths; empty: all
	Exclude []string
}

// notText are file endings that a reader of text has no use for.
var notText = strings.Fields(".jpg .jpeg .png .gif .webp .svg .ico .avif .bmp .css .js .mjs .map .woff .woff2 .ttf .otf .eot " +
	".mp3 .mp4 .m4a .wav .ogg .webm .mov .avi .zip .gz .tgz .bz2 .xz .7z .rar .tar .exe .msi .dmg .pkg .deb .rpm .apk .iso .bin " +
	".pdf .doc .docx .xls .xlsx .ppt .pptx .epub")

// Clean returns the one form of an address by which pages are told apart, and whether it is an address of the web at all.
func Clean(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Host == "" {
		return nil, false
	}
	u.Host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	u.Fragment, u.RawFragment = "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, true
}

// Has says whether u belongs to the scope and can be a text page.
func (s Scope) Has(u *url.URL) bool {
	begins := func(p string) bool { return strings.HasPrefix(u.Path, p) }
	return u.Host == s.Host && (len(s.Include) == 0 || slices.ContainsFunc(s.Include, begins)) && !slices.ContainsFunc(s.Exclude, begins) &&
		!slices.Contains(notText, strings.ToLower(path.Ext(u.Path)))
}

// Section is one part of a page: a heading and the text under it.
type Section struct {
	Level   int    `json:"level"` // 0: before the first heading
	Heading string `json:"heading"`
	Text    string `json:"text"`
}

// Sections cuts Markdown at its headings. Lines inside code are no headings.
func Sections(md string) []Section {
	out := []Section{{}}
	code := false
	var b strings.Builder
	flush := func() {
		out[len(out)-1].Text = strings.TrimSpace(b.String())
		b.Reset()
	}
	for line := range strings.Lines(md) {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "```") {
			code = !code
		}
		n := len(s) - len(strings.TrimLeft(s, "#"))
		if !code && n >= 1 && n <= 6 && strings.HasPrefix(s[n:], " ") && len(out) < 2000 {
			flush()
			out = append(out, Section{Level: n, Heading: strings.TrimSpace(s[n:])})
			continue
		}
		b.WriteString(line)
	}
	flush()
	if out[0].Text == "" && len(out) > 1 {
		out = out[1:]
	}
	return out
}

// Words brings a text to the form in which quotes are compared: link addresses and Markdown signs gone, one space between
// words, lower case, plain quotation marks and dashes.
func Words(s string) string {
	var b strings.Builder
	space := true
	for i := 0; i < len(s); {
		if s[i] == ']' && i+1 < len(s) && s[i+1] == '(' { // "[label](address)": the address is not text
			if k := strings.IndexByte(s[i:min(len(s), i+2100)], ')'); k > 0 && !strings.ContainsAny(s[i:i+k], " \n") {
				i += k + 1
				continue
			}
		}
		r, n := rune(s[i]), 1
		if r >= 0x80 {
			for _, r = range s[i:min(len(s), i+4)] {
				break
			}
			n = max(1, len(string(r)))
			if r == unicode.ReplacementChar {
				n = 1
			}
		}
		i += n
		switch {
		case unicode.IsSpace(r) || strings.ContainsRune("*_`#|[]\\", r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		case strings.ContainsRune("‘’‚′", r):
			r = '\''
		case strings.ContainsRune("“”„″«»", r):
			r = '"'
		case strings.ContainsRune("‐‑‒–—−", r):
			r = '-'
		}
		space = false
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimSpace(b.String())
}

// Page is a text prepared for many questions about quotes.
type Page struct{ words string }

// NewPage prepares a text.
func NewPage(text string) Page { return Page{" " + Words(text) + " "} }

// Has says whether quote is on the page: at least min characters, whole words at both ends, in the same order.
func (p Page) Has(quote string, min int) bool {
	q := strings.Trim(Words(quote), " .,;:\"'")
	if len(q) < min || q == "" {
		return false
	}
	for from := 0; ; {
		k := strings.Index(p.words[from:], q)
		if k < 0 {
			return false
		}
		at := from + k
		if !inWord(p.words, at) && !inWord(p.words, at+len(q)) {
			return true
		}
		from = at + 1
	}
}

// inWord says whether position i of s lies between two letters or digits.
func inWord(s string, i int) bool {
	isWord := func(c byte) bool { return c >= 0x80 || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }
	return i > 0 && i < len(s) && isWord(s[i-1]) && isWord(s[i])
}

// Change is what differs between two versions of a page.
type Change struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	More    int      `json:"more,omitempty"` // changed lines that are not listed
}

// Diff compares two texts line by line, as sets: a line that only moved is no change. nil means that nothing changed.
func Diff(old, now string, max int) *Change {
	count := map[string]int{}
	lines := func(s string, f func(string)) {
		for l := range strings.Lines(s) {
			if l = strings.Join(strings.Fields(l), " "); l != "" {
				f(l)
			}
		}
	}
	lines(old, func(l string) { count[l]++ })
	c := Change{Added: []string{}, Removed: []string{}}
	put := func(dst *[]string, l string) {
		if len(*dst) >= max {
			c.More++
			return
		}
		if len(l) > 500 {
			l = strings.ToValidUTF8(l[:500], "") + "…"
		}
		*dst = append(*dst, l)
	}
	lines(now, func(l string) {
		if count[l] > 0 {
			count[l]--
			return
		}
		put(&c.Added, l)
	})
	lines(old, func(l string) {
		if count[l] > 0 {
			count[l]--
			put(&c.Removed, l)
		}
	})
	if len(c.Added)+len(c.Removed) == 0 {
		return nil
	}
	return &c
}

// Trim leaves lines out, from the end of the longer list, until the change takes at most max bytes as JSON. They are
// counted in More.
func (c *Change) Trim(max int) {
	longer := func() *[]string {
		if len(c.Removed) > len(c.Added) {
			return &c.Removed
		}
		return &c.Added
	}
	// SECURITY: a changed page can have very many lines, so the whole change is not encoded again for every line left
	// out (CWE-407). Each line is taken off the size once; the exact loop below then has only a few steps.
	if b, err := json.Marshal(c); err == nil {
		for size := len(b); size > max; {
			l := longer()
			if len(*l) <= 1 {
				break
			}
			line, err := json.Marshal((*l)[len(*l)-1])
			if err != nil {
				break
			}
			size -= len(line) + 1 // the line and its comma
			*l = (*l)[:len(*l)-1]
			c.More++
		}
	}
	for len(c.Added)+len(c.Removed) > 0 {
		if b, err := json.Marshal(c); err == nil && len(b) <= max {
			return
		}
		l := longer()
		*l = (*l)[:len(*l)-1]
		c.More++
	}
}
