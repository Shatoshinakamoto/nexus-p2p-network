package peerhost

// domains.go -- shows a site under a person's own domain name, after the domain's DNS said which site it is (row DSV-14).
//
// Purpose: the provider lists the names it agrees to serve (web.domains). The holder of a name proves control of it with a DNS
// TXT record "_nexus-site.<name>" = "nexus-site=<site id>". Certificates come from the provider's own HTTPS proxy, which asks
// GET /nexus/domain?domain=<name> before it gets one; this program accepts no certificate authority's terms by itself.
//
// Inputs / trust boundaries: the Host header and the domain parameter (anybody), DNS answers (whoever runs the zone).
// Output: a site id, or nothing.
//
// Security controls: CWE-346 (only listed names, each proved by exactly one site id; the name is its own origin), CWE-350
// (the record is asked again every few minutes, so a name that moved away stops), CWE-400 / CWE-770 (DNS is asked only for
// listed names, one question at a time for each, with a time limit), CWE-918 (nothing is fetched, only TXT records).
//
// Dependencies: Go standard library.

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const (
	maxDomains  = 64
	domainLabel = "_nexus-site."
	domainValue = "nexus-site="
	domainGood  = 5 * time.Minute // how long a proof is believed
	domainBad   = time.Minute     // how long a missing one is, so that a new record shows up soon
	domainAsk   = 5 * time.Second
	domainPath  = "/nexus/domain"
)

// ownDomains answers which site a listed name shows.
type ownDomains struct {
	names map[string]*ownDomain // fixed at start
	txt   func(context.Context, string) ([]string, error)
	now   func() time.Time
}

type ownDomain struct {
	mu    sync.Mutex
	id    string
	until time.Time
}

// validDomains reports whether the names can be served beside sites below base: at most maxDomains host names in small letters,
// none twice, and none equal to, below or above base. SECURITY: below is the space of the site ids; a name above base could set
// cookies for every site and the report page (CWE-1275).
func validDomains(names []string, base string) bool {
	base = strings.ToLower(base)
	seen := map[string]bool{}
	for _, n := range names {
		if !reach.ValidHostName(n) || n != strings.ToLower(n) || !strings.Contains(n, ".") || net.ParseIP(n) != nil ||
			n == base || strings.HasSuffix(n, "."+base) || strings.HasSuffix(base, "."+n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return len(names) <= maxDomains
}

func newOwnDomains(names []string, txt func(context.Context, string) ([]string, error), now func() time.Time) *ownDomains {
	if txt == nil {
		txt = net.DefaultResolver.LookupTXT
	}
	d := &ownDomains{names: make(map[string]*ownDomain, len(names)), txt: txt, now: now}
	for _, n := range names {
		d.names[n] = &ownDomain{}
	}
	return d
}

// site returns the site id that the DNS of a listed name proves, or "".
func (d *ownDomains) site(ctx context.Context, host string) string {
	e := d.names[host]
	if e == nil {
		return "" // SECURITY: no DNS question for a name the provider did not list
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if d.now().Before(e.until) {
		return e.id
	}
	// The answer is kept for others, so a visitor who leaves must not cancel the question.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), domainAsk)
	defer cancel()
	// SECURITY: the final dot keeps the resolver from trying its own search suffixes after "no such name" (CWE-350).
	records, err := d.txt(ctx, domainLabel+host+".")
	id, keep := "", domainBad
	if err == nil {
		for _, r := range records {
			v, ok := strings.CutPrefix(strings.TrimSpace(r), domainValue)
			if !ok {
				continue
			}
			if _, bad := ParseSiteID(v); bad != nil || (id != "" && id != v) {
				id = "" // SECURITY: a wrong or a second site id proves nothing
				break
			}
			id = v
		}
	}
	if id != "" {
		keep = domainGood
	}
	e.id, e.until = id, d.now().Add(keep)
	return id
}

// ask answers the provider's own HTTPS proxy: may a certificate be got for this name? 200 only for a proved name, and only
// for a caller on this computer. SECURITY: a request that a proxy passed on comes from loopback too, so one with a forwarding
// header is refused; the proxy's own question has none.
func (d *ownDomains) ask(w http.ResponseWriter, r *http.Request, held func(string) bool) {
	from, _, err := net.SplitHostPort(r.RemoteAddr)
	passedOn := r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("Forwarded") != ""
	if ip := net.ParseIP(from); err != nil || ip == nil || !ip.IsLoopback() || passedOn {
		page(w, http.StatusNotFound, "There is no such site here.")
		return
	}
	id := d.site(r.Context(), strings.ToLower(r.URL.Query().Get("domain")))
	if id == "" || !held(id) {
		page(w, http.StatusNotFound, "No.")
		return
	}
	page(w, http.StatusOK, "Yes.")
}
