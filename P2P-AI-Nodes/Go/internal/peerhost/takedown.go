package peerhost

// takedown.go -- reports about a shown site, and the provider's own no to a site (DSV-92).
//
// Purpose: a person who shows other people's sites must be able to hear that one is harmful and to stop showing it at once,
// without a restart. Each provider decides for its own computer: there is no list that others can write to, so nobody can take
// a site down everywhere (docs/features/peer-hosting.md).
//
// How it works: visitors send a report on the page /report of the bare web domain. The provider reads the reports with
// "p2phost reports" and answers with "refuse" or "dismiss". "refuse" writes refusals.json; a provider that runs sees the change
// within seconds, stops showing the site, forgets the release and removes the blocks that nothing else needs.
//
// Inputs / trust boundaries: a report is untrusted text from anybody on the internet. refusals.json and the commands belong to
// the provider. Outputs: two files in the state folder, readable by the provider only.
//
// Security controls: CWE-770 / CWE-400 (NIST SC-5) small bodies, a slow total rate, caps per site and in all; CWE-20 closed
// reasons, checked site ids; CWE-117 / CWE-150 control and direction characters are removed; CWE-79 the page holds no text
// of a visitor but a checked site id, and a strict policy; CWE-352 / CWE-346 a form of another origin is refused; CWE-359 no
// address of the reporter is kept; CWE-362 a lock between programs; CWE-636 a damaged file never brings a site back.
//
// Dependencies: Go standard library, internal/fleet (lock between programs).

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const (
	maxReports     = 1000 // kept in all
	maxSiteReports = 50   // kept for one site, so one target cannot fill the list
	maxRefusals    = 100_000
	reportEvery    = 3 * time.Second // on average, for all visitors together
	reportBurst    = 20
	lookAgain      = 2 * time.Second
)

// reportReasons are the closed list of the form; the text is what a visitor reads.
var reportReasons = [][2]string{{"illegal", "It is illegal"}, {"harms_person", "It harms or exposes a person"},
	{"deception", "It deceives visitors or spreads harmful programs"}, {"copyright", "It uses my work without a right to"},
	{"other", "Something else"}}

// SiteReport is one message about a shown site.
type SiteReport struct {
	Site    string `json:"site"`
	At      int64  `json:"at"`
	Reason  string `json:"reason"`
	Text    string `json:"text,omitempty"`
	Contact string `json:"contact,omitempty"`
}

// Refusal is one site that this provider does not keep or show.
type Refusal struct {
	Site string `json:"site"`
	At   int64  `json:"at"`
	Note string `json:"note,omitempty"`
}

func reportsFile(state string) string  { return filepath.Join(state, "reports.json") }
func refusalsFile(state string) string { return filepath.Join(state, "refusals.json") }

// readRows reads a small JSON list of the state folder; a missing file is an empty list.
func readRows[T any](path string) ([]T, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		return nil, errors.New(filepath.Base(path) + " cannot be read")
	}
	b, err := os.ReadFile(path)
	var rows []T
	if err != nil || strictJSON(b, &rows) != nil {
		return nil, errors.New(filepath.Base(path) + " is damaged")
	}
	return rows, nil
}

// changeRows reads, changes and writes a list while no other program does.
func changeRows[T any](path string, change func([]T) ([]T, error)) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errors.New("the state folder cannot be made")
	}
	unlock, err := fleet.LockFile(path+".lock", 5*time.Second)
	if err != nil {
		return errors.New("another program is changing " + filepath.Base(path))
	}
	defer unlock()
	rows, err := readRows[T](path)
	if err != nil {
		return err
	}
	if rows, err = change(rows); err != nil {
		return err
	}
	if rows == nil {
		rows = []T{}
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	return writeFile(path, b)
}

// Reports lists what visitors reported, oldest first.
func Reports(state string) ([]SiteReport, error) { return readRows[SiteReport](reportsFile(state)) }

// Refusals lists the sites refused by command. The settings' refused_sites are not in it.
func Refusals(state string) ([]Refusal, error) { return readRows[Refusal](refusalsFile(state)) }

// Refuse stops this provider from keeping and showing site, and clears the reports about it.
func Refuse(state, site, note string, now time.Time) error {
	if _, err := ParseSiteID(site); err != nil {
		return err
	}
	err := changeRows(refusalsFile(state), func(rows []Refusal) ([]Refusal, error) {
		rows = slices.DeleteFunc(rows, func(r Refusal) bool { return r.Site == site })
		if len(rows) >= maxRefusals {
			return nil, errors.New("the list of refused sites is full")
		}
		return append(rows, Refusal{site, now.Unix(), plainText(note, 500)}), nil
	})
	if err != nil {
		return err
	}
	return Dismiss(state, site)
}

// Allow takes a refusal back. The site returns only when its owner sends it again.
func Allow(state, site string) error {
	return changeRows(refusalsFile(state), func(rows []Refusal) ([]Refusal, error) {
		n := len(rows)
		rows = slices.DeleteFunc(rows, func(r Refusal) bool { return r.Site == site })
		if len(rows) == n {
			return nil, errors.New("this site is not refused by command; look at refused_sites in the settings")
		}
		return rows, nil
	})
}

// Dismiss removes the reports about site.
func Dismiss(state, site string) error {
	return changeRows(reportsFile(state), func(rows []SiteReport) ([]SiteReport, error) {
		return slices.DeleteFunc(rows, func(r SiteReport) bool { return r.Site == site }), nil
	})
}

// plainText keeps at most n characters of s that a terminal and a log can show safely.
func plainText(s string, n int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r == '\n' || r == '\t':
			r = ' '
		case r == unicode.ReplacementChar || !unicode.IsPrint(r): // SECURITY: also direction marks (CWE-150)
			continue
		}
		if n--; n < 0 {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// refusals follows the two lists of a running provider.
type refusals struct {
	fixed map[string]bool // refused_sites of the settings
	file  string

	mu   sync.Mutex
	next time.Time
	st   os.FileInfo
	ids  map[string]bool
}

// has reports whether id is refused now.
func (f *refusals) has(id string) bool {
	if f.fixed[id] {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := time.Now(); !t.Before(f.next) {
		f.next = t.Add(lookAgain)
		f.read()
	}
	return f.ids[id]
}

// read loads the file when it changed. SECURITY: a damaged or unreadable file keeps the last list, so no site comes back
// by an accident (CWE-636).
func (f *refusals) read() {
	st, err := os.Lstat(f.file)
	if err == nil && f.st != nil && os.SameFile(st, f.st) && st.ModTime().Equal(f.st.ModTime()) && st.Size() == f.st.Size() {
		return
	}
	rows, err := readRows[Refusal](f.file)
	if err != nil {
		return
	}
	f.st, f.ids = st, make(map[string]bool, len(rows))
	for _, r := range rows {
		f.ids[r.Site] = true
	}
}

// dropRefused forgets every held site that is refused, with the blocks that nothing else needs, and returns how many.
func (p *Provider) dropRefused() (n int) {
	p.making.Lock()
	defer p.making.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, h := range p.holds {
		if !p.refused.has(id) {
			continue
		}
		// id is a key of the map, so it is a checked site id and safe as a file name (CWE-22).
		if err := os.Remove(filepath.Join(p.holdDir(), id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			p.opt.Logf("peerhost hold=%s outcome=refused_not_removed", id) // it is not shown; the next round tries again
			continue
		}
		p.put(id, nil)
		for _, c := range h.cids {
			waits := false
			for _, m := range p.pending {
				_, w := m[c]
				waits = waits || w
			}
			if len(p.readers[c]) == 0 && !waits {
				p.opt.Pool.Remove(c)
			}
		}
		p.opt.Logf("peerhost hold=%s outcome=refused_and_removed", id)
		n++
	}
	return n
}

// reportPolicy is for the provider's own page: no script, no picture, a form to itself only.
const reportPolicy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// reporter answers on the bare web domain: a short page, and the form for reports.
type reporter struct {
	state string
	held  func(id string) bool
	now   func() time.Time
	logf  func(string, ...any)

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (q *reporter) allow() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	t := q.now()
	q.tokens = min(reportBurst, q.tokens+float64(t.Sub(q.last))/float64(reportEvery))
	q.last = t
	if q.tokens < 1 {
		return false
	}
	q.tokens--
	return true
}

func (q *reporter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", reportPolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	switch {
	case r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		page(w, http.StatusOK, "This computer shows sites of other people. To report one, open /report here.")
	case r.URL.Path != "/report":
		page(w, http.StatusNotFound, "This page does not exist.")
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		site := r.URL.Query().Get("site")
		if _, err := ParseSiteID(site); err != nil {
			site = "" // SECURITY: only a checked id (a-z, 2-7) is written into the page (CWE-79)
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, reportForm(site))
	case r.Method == http.MethodPost:
		q.take(w, r)
	default:
		h.Set("Allow", "GET, HEAD, POST")
		page(w, http.StatusMethodNotAllowed, "This is not possible here.")
	}
}

func reportForm(site string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
		`<title>Report a site</title><h1>Report a site</h1><p>The person who runs this computer reads your report. They can stop ` +
		`showing the site here. Other computers may still show it.</p><form method="post" action="/report">` +
		`<p><label>Site id, the first part of its address<br><input name="site" size="56" required value="` + site + `"></label></p>` +
		`<p><label>What is wrong<br><select name="reason">`)
	for _, r := range reportReasons {
		b.WriteString(`<option value="` + r[0] + `">` + r[1] + `</option>`)
	}
	b.WriteString(`</select></label></p><p><label>Details, with the page's address<br><textarea name="text" rows="6" cols="60" ` +
		`maxlength="2000"></textarea></label></p><p><label>How to reach you, if you want an answer<br><input name="contact" ` +
		`size="56" maxlength="200"></label></p><p><button>Send</button></p></form></html>`)
	return b.String()
}

func (q *reporter) take(w http.ResponseWriter, r *http.Request) {
	// SECURITY: a shown site is a neighbour below the same domain; it must not send reports in its visitors' names (CWE-352).
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
		page(w, http.StatusForbidden, "Open the form on this page.")
		return
	}
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); ct != "application/x-www-form-urlencoded" {
		page(w, http.StatusUnsupportedMediaType, "Use the form.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil {
		page(w, http.StatusRequestEntityTooLarge, "The report is too long.")
		return
	}
	site := strings.TrimSpace(r.PostForm.Get("site"))
	reason := r.PostForm.Get("reason")
	if _, err := ParseSiteID(site); err != nil || !slices.ContainsFunc(reportReasons, func(x [2]string) bool { return x[0] == reason }) {
		page(w, http.StatusBadRequest, "Enter the site id and choose a reason.")
		return
	}
	if !q.held(site) {
		page(w, http.StatusNotFound, "This computer does not show that site.")
		return
	}
	if !q.allow() {
		w.Header().Set("Retry-After", "60")
		page(w, http.StatusTooManyRequests, "Too many reports at the moment. Try again in a minute.")
		return
	}
	rep := SiteReport{site, q.now().Unix(), reason, plainText(r.PostForm.Get("text"), 2000), plainText(r.PostForm.Get("contact"), 200)}
	err := changeRows(reportsFile(q.state), func(rows []SiteReport) ([]SiteReport, error) {
		n := 0
		for _, x := range rows {
			if x.Site == site {
				n++
			}
		}
		if n >= maxSiteReports || len(rows) >= maxReports {
			return nil, errReportsFull
		}
		return append(rows, rep), nil
	})
	if err != nil && !errors.Is(err, errReportsFull) {
		page(w, http.StatusInternalServerError, "The report could not be saved. Try again later.")
		return
	}
	q.logf("peerhost report site=%s reason=%s saved=%t", site, reason, err == nil)
	if err != nil {
		page(w, http.StatusServiceUnavailable, "There are many reports about this already, and they are waiting to be read.")
		return
	}
	page(w, http.StatusOK, "Thank you. The person who runs this computer will read your report.")
}

var errReportsFull = errors.New("reports_full")

// hostOf is the host name of a request, small letters, without the port.
func hostOf(r *http.Request) string {
	host := strings.ToLower(r.Host)
	if a, _, err := net.SplitHostPort(host); err == nil {
		host = a
	}
	return host
}
