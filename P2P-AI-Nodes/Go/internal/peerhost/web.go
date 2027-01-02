package peerhost

// web.go -- shows the public sites a provider holds to ordinary browsers.
//
// Purpose: "https://<site id>.<domain>/" answers with the files of the newest release. Each site has its own host name, so
// the browser keeps sites apart: one cannot read the storage or the pages of another.
//
// Inputs / trust boundaries: requests from anybody; site content from an owner the provider may not know. Only GET and
// HEAD; nothing in a request reaches the disk as a name. Outputs: file bytes, each block checked against its hash first.
//
// Security controls: CWE-22 (files are looked up in a map, never on the disk), CWE-346 (one origin per site; an address without
// a site name gets nothing), CWE-345 (hash check on every read), CWE-613 (a release past its end date is not shown), CWE-116 /
// CWE-693 (fixed content types, nosniff, a policy against framing and plug-ins), CWE-601 (redirects stay on the same path),
// CWE-770 (requests at once, daily budget, speed), CWE-400 (a time limit for a visitor who stops reading), CWE-532 (no visitor addresses in logs).
//
// Dependencies: Go standard library.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

// siteIndex is a release made ready for answering.
type siteIndex struct {
	files              map[string]*siteFile
	notFound, fallback string
	at                 time.Time
	until              int64
}

type siteFile struct {
	size   int64
	ctype  string
	etag   string
	blocks []sharestore.CID
}

func newSiteIndex(h Head, r *Release) *siteIndex {
	x := &siteIndex{files: make(map[string]*siteFile, len(r.Files)), notFound: r.NotFound, fallback: r.Fallback,
		at: time.Unix(h.At, 0), until: h.Until}
	for _, f := range r.Files {
		cs, _ := parseCIDs(f.Blocks) // checked by ParseRelease
		sum := sha256.Sum256([]byte(strings.Join(f.Blocks, ",")))
		x.files[f.Path] = &siteFile{f.Size, f.Type, `"` + hex.EncodeToString(sum[:16]) + `"`, cs}
	}
	return x
}

// find returns the file for a request path, or a redirect to the same path with a slash at the end.
func (x *siteIndex) find(p string) (f *siteFile, slash bool) {
	p = strings.TrimPrefix(p, "/")
	if p == "" || strings.HasSuffix(p, "/") {
		return x.files[p+"index.html"], false
	}
	if f := x.files[p]; f != nil {
		return f, false
	}
	if f := x.files[p+".html"]; f != nil {
		return f, false
	}
	return nil, x.files[p+"/index.html"] != nil
}

// blockReader reads a file from its blocks; every block is checked against its hash by Read.
type blockReader struct {
	src  sharestore.Reader
	f    *siteFile
	at   int64
	have int64 // index of cur, -1 for none
	cur  []byte
}

func (r *blockReader) Read(b []byte) (int, error) {
	if r.at >= r.f.size {
		return 0, io.EOF
	}
	i := r.at / SiteChunk
	if i != r.have {
		cur, ok := r.src.Read(r.f.blocks[i])
		// SECURITY: a block of the wrong length would shift the rest of the file (CWE-345).
		if !ok || int64(len(cur)) != min(SiteChunk, r.f.size-i*SiteChunk) {
			return 0, errors.New("block_missing")
		}
		r.cur, r.have = cur, i
	}
	n := copy(b, r.cur[r.at-i*SiteChunk:])
	r.at += int64(n)
	return n, nil
}

func (r *blockReader) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		off += r.at
	case io.SeekEnd:
		off += r.f.size
	}
	if off < 0 {
		return 0, errors.New("bad_seek")
	}
	r.at = off
	return off, nil
}

// SitePolicy is sent with every page. A site may load what it likes (it is its owner's page on its own origin) but nobody may
// put it into a frame of another page, and no plug-in runs.
const SitePolicy = "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"

// WebHandler answers for sites below domain ("sites.example.org" or "localhost"). maxOpen caps requests at once. own are
// people's own names; each shows the site that its DNS proves (domains.go).
func (p *Provider) WebHandler(domain string, maxOpen int, own ...string) http.Handler {
	lookup := func(id string) *siteIndex {
		p.mu.Lock()
		defer p.mu.Unlock()
		if h := p.holds[id]; h != nil {
			return h.site // nil for a vault, which is never shown
		}
		return nil
	}
	sites := serveSites(domain, maxOpen, lookup, p.opt.Pool, p.opt.Meter, p.opt.Now)
	domain = strings.ToLower(domain)
	reports := &reporter{state: p.opt.Dir, held: func(id string) bool { return lookup(id) != nil }, now: p.opt.Now, logf: p.opt.Logf,
		tokens: reportBurst, last: p.opt.Now()}
	domains := newOwnDomains(own, p.lookupTXT, p.opt.Now)
	held := func(id string) bool { return lookup(id) != nil && !p.refused.has(id) }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerWithin(w, webAnswerIn)
		host := hostOf(r)
		if r.URL.Path == domainPath && loopback(net.JoinHostPort(host, "0")) {
			domains.ask(w, r, held)
			return
		}
		if id := domains.site(r.Context(), host); id != "" {
			// From here the request is one for the site's own name: the same limits, takedown and headers apply.
			host = id + "." + domain
			r = r.Clone(r.Context())
			r.Host = host
		}
		if host == domain {
			reports.ServeHTTP(w, r)
			return
		}
		// Asked for at every request, so a site is gone the moment the provider refuses it, before its blocks are.
		if id, ok := strings.CutSuffix(host, "."+domain); ok && p.refused.has(id) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", reportPolicy)
			page(w, http.StatusUnavailableForLegalReasons, "The person who runs this computer does not show this site.")
			return
		}
		sites.ServeHTTP(w, r)
	})
}

func serveSites(domain string, maxOpen int, lookup func(string) *siteIndex, src sharestore.Reader, m *Meter, now func() time.Time) http.Handler {
	slots := make(chan struct{}, maxOpen)
	domain = "." + strings.ToLower(domain)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answerWithin(w, webAnswerIn)
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", SitePolicy)
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Origin-Agent-Cluster", "?1")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			page(w, http.StatusMethodNotAllowed, "This site can only be read.")
			return
		}
		id, ok := strings.CutSuffix(hostOf(r), domain)
		x := (*siteIndex)(nil)
		if ok {
			x = lookup(id)
		}
		if x == nil {
			page(w, http.StatusNotFound, "There is no such site here.")
			return
		}
		if now().Unix() >= x.until {
			page(w, http.StatusGone, "This release has ended. Its owner has to publish again.")
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			h.Set("Retry-After", "5")
			page(w, http.StatusServiceUnavailable, "Too many visitors at once. Try again soon.")
			return
		}
		if !m.OpenFor(lendlimits.Sites) {
			h.Set("Retry-After", "600")
			page(w, http.StatusServiceUnavailable, "This provider is closed now or has given all it can today.")
			return
		}
		out := meteredWriter{w, m, r.Context().Done()}
		f, slash := x.find(r.URL.Path)
		if slash {
			// SECURITY: only the path, written again with escapes and one leading slash, so "//other.example" cannot become
			// another host (CWE-601).
			u := url.URL{Path: "/" + strings.TrimLeft(r.URL.Path, "/") + "/", RawQuery: r.URL.RawQuery}
			h.Set("Location", u.String())
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		if f == nil && x.fallback != "" {
			f = x.files[x.fallback]
		}
		if f == nil {
			nf := x.files[x.notFound]
			if nf == nil {
				page(out, http.StatusNotFound, "This page does not exist.")
				return
			}
			h.Set("Content-Type", nf.ctype)
			w.WriteHeader(http.StatusNotFound)
			if r.Method == http.MethodGet {
				_, _ = io.Copy(out, &blockReader{src: src, f: nf, have: -1})
			}
			return
		}
		h.Set("Content-Type", f.ctype)
		h.Set("ETag", f.etag)
		h.Set("Cache-Control", "public, max-age=0, must-revalidate")
		http.ServeContent(out, r, "", x.at, &blockReader{src: src, f: f, have: -1})
	})
}

func page(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}
