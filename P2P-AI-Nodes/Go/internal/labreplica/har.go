// Package labreplica turns a recorded capture (a HAR file) of a person's own web app into a replica that answers on
// loopback inside an offline security lab (ADR-063, docs/features/recorded-capture-replica.md). Batch B5 of the
// tool-integrations plan, 2026-12-12. The idea of a "practice environment from a recorded web app" comes from REA
// (morluto/rea, MIT); no REA code is used, this is our own Go implementation.
//
// Why: dynamic lab tools (fingerprinting, header checks, crawlers, fuzzers) need a running app. Running the person's
// real app inside the lab is the pentest thread's target-app runner (ARTEX increment 2). A replica is the safer
// alternative when the app cannot or should not run: the person records their app in a browser ("Save all as HAR"),
// uploads the file as a lab input, and the lab serves exactly what was recorded, from memory, on 127.0.0.1 only.
// Nothing is executed and nothing leaves the lab.
//
// This file: the HAR 1.2 subset we read, and Load, which validates and normalises it into a Capture.
//
// Inputs / trust boundary: the HAR file is untrusted (person-supplied, possibly hand-edited or hostile). Everything
// in it is treated as data: no URL in it is ever fetched, no script in it is ever run.
//
// Security controls:
//   - Bounded parsing: the reader is capped (Options.MaxBytes), and so are the number of entries kept, each body, each
//     header and the number of origins (CWE-400, CWE-770). JSON decoding uses encoding/json into fixed structs
//     (no reflection into arbitrary types, no YAML, no gob: CWE-502).
//   - Credentials never kept: request headers (Authorization, Cookie, API keys) and request cookies are not even
//     decoded into memory; Set-Cookie values in responses are replaced by "REDACTED" while their attributes (Secure,
//     HttpOnly, SameSite, Path) are kept because header and cookie-flag checks are what lab tools look at
//     (CWE-522, CWE-532, CWE-200).
//   - Header injection: header names must be RFC 9110 tokens and values must not hold CR, LF or NUL; anything else is
//     dropped (CWE-113, CWE-93). Only an allow-list of response headers is replayed (content and security headers).
//   - Origins: only entries for the chosen origin hosts are kept, so a capture that also recorded third-party sites
//     (CDNs, analytics, sign-in providers) never makes the lab impersonate them (CWE-346). Location headers that point
//     at another host are dropped; same-origin ones are rewritten to a path.
//   - Scheme allow-list: http and https URLs only; data:, file:, blob:, ws: and others are dropped (CWE-20, CWE-73).
//   - Base64 bodies are decoded strictly; a body that fails to decode drops its entry (CWE-20).
//
// Dependencies: Go standard library only.
package labreplica

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Default limits. Each can be lowered (never raised past the hard caps) through Options.
const (
	DefaultMaxBytes   = 64 << 20 // the HAR file as read
	DefaultMaxEntries = 5000     // entries kept after filtering
	DefaultMaxBody    = 4 << 20  // one response body after decoding
	hardMaxBytes      = 256 << 20
	hardMaxEntries    = 50000
	hardMaxBody       = 32 << 20
	maxOrigins        = 8
	maxHeaderValue    = 8 << 10
	maxHeadersPerResp = 64
	maxPathLen        = 4096
	maxReqBodyHash    = 1 << 20 // request bodies longer than this are not used for matching
)

// replayHeaders is the allow-list of response headers a replica sends back (canonical form). Content headers make
// the replica answer like the app; security headers are what fingerprinting and header-check tools inspect.
var replayHeaders = map[string]bool{
	"Content-Type": true, "Content-Language": true, "Content-Disposition": true, "Cache-Control": true,
	"Expires": true, "Etag": true, "Last-Modified": true, "Vary": true, "Allow": true, "Location": true,
	"Content-Security-Policy": true, "Content-Security-Policy-Report-Only": true, "Strict-Transport-Security": true,
	"X-Content-Type-Options": true, "X-Frame-Options": true, "Referrer-Policy": true, "Permissions-Policy": true,
	"Cross-Origin-Opener-Policy": true, "Cross-Origin-Embedder-Policy": true, "Cross-Origin-Resource-Policy": true,
	"Access-Control-Allow-Origin": true, "Access-Control-Allow-Credentials": true, "Access-Control-Allow-Methods": true,
	"Access-Control-Allow-Headers": true, "Access-Control-Expose-Headers": true, "Access-Control-Max-Age": true,
	"Www-Authenticate": true, "Server": true, "X-Powered-By": true, "Set-Cookie": true,
}

// tokenRe is an RFC 9110 header field name (token). RE2: linear time (CWE-1333).
var tokenRe = regexp.MustCompile(`^[!#$%&'*+.^_|~0-9A-Za-z-]{1,64}$`)

// hostRe is a host or host:port as kept for origins: letters, digits, dots, hyphens, an optional bracketed IPv6
// literal, an optional port. Lower-cased before the check.
var hostRe = regexp.MustCompile(`^(\[[0-9a-f:.]{2,45}\]|[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)(:[0-9]{1,5})?$`)

// methodRe is an HTTP method token in upper case.
var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// harFile is the subset of HAR 1.2 we read. Request headers and cookies are deliberately absent, so they are never
// decoded into memory.
type harFile struct {
	Log struct {
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harEntry struct {
	Request struct {
		Method   string `json:"method"`
		URL      string `json:"url"`
		PostData *struct {
			Text string `json:"text"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int `json:"status"`
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
		Content struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

// Header is one replayed response header.
type Header struct{ Name, Value string }

// Response is what the replica sends for one recorded request.
type Response struct {
	Status  int
	Headers []Header
	Body    []byte
}

// Entry is one kept request/response pair.
type Entry struct {
	Method string
	// Path is the raw (escaped) path as recorded; matching is exact, so traversal probes like /a/../b miss.
	Path string
	// Query is the recorded query normalised (parameters sorted); "" when there was none.
	Query string
	// BodyHash is the SHA-256 (hex) of the recorded request body, "" when there was none.
	BodyHash string
	// HTTPS is true when the entry was recorded over https (the passive web checks need it for HSTS, cookie
	// Secure flags and mixed content; the replica itself always serves plain HTTP on loopback).
	HTTPS    bool
	Response Response
}

// Capture is a validated, normalised recording.
type Capture struct {
	// Origins are the hosts (host or host:port, lower case) whose entries were kept.
	Origins []string
	Entries []Entry
	// Dropped counts entries left out, by reason, so the report can say what the replica does not cover.
	Dropped map[string]int
	// CookiesRedacted counts Set-Cookie values replaced by REDACTED.
	CookiesRedacted int
}

// Options bound Load. Zero values mean the defaults.
type Options struct {
	MaxBytes   int64
	MaxEntries int
	MaxBody    int
	// Origins restricts the kept entries to these hosts. Empty: the host of the first HTML page, else the most
	// frequent host.
	Origins []string
}

func (o Options) limits() (int64, int, int) {
	mb, me, mbody := o.MaxBytes, o.MaxEntries, o.MaxBody
	if mb <= 0 || mb > hardMaxBytes {
		mb = DefaultMaxBytes
	}
	if me <= 0 || me > hardMaxEntries {
		me = DefaultMaxEntries
	}
	if mbody <= 0 || mbody > hardMaxBody {
		mbody = DefaultMaxBody
	}
	return mb, me, mbody
}

// ErrTooLarge means the HAR file is bigger than Options.MaxBytes.
var ErrTooLarge = errors.New("labreplica: the capture is larger than the limit")

// NormaliseHost lower-cases and checks a host or host:port, as given on the command line or found in a URL.
// It returns "" for anything that is not a plain host (no user info, path or spaces).
func NormaliseHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if !hostRe.MatchString(h) {
		return ""
	}
	return h
}

// Load reads a HAR file and returns the validated capture.
//
// Security: see the package comment. Load never fetches a URL and never runs anything; errors carry no capture
// content (CWE-209).
func Load(r io.Reader, o Options) (*Capture, error) {
	maxBytes, maxEntries, maxBody := o.limits()
	// SECURITY: read at most maxBytes+1 so a larger file is refused instead of filling memory (CWE-400).
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, errors.New("labreplica: the capture could not be read")
	}
	if int64(len(raw)) > maxBytes {
		return nil, ErrTooLarge
	}
	var f harFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&f); err != nil {
		return nil, errors.New("labreplica: the capture is not a HAR (JSON) file")
	}
	c := &Capture{Dropped: map[string]int{}}

	origins, err := chooseOrigins(f.Log.Entries, o.Origins)
	if err != nil {
		return nil, err
	}
	c.Origins = origins
	allowed := map[string]bool{}
	for _, h := range origins {
		allowed[h] = true
	}

	for i := range f.Log.Entries {
		e := &f.Log.Entries[i]
		if len(c.Entries) >= maxEntries {
			c.Dropped["over the entry limit"]++
			continue
		}
		u, ok := parseURL(e.Request.URL)
		if !ok {
			c.Dropped["not an http or https URL"]++
			continue
		}
		if !allowed[NormaliseHost(u.Host)] {
			// SECURITY: other sites in the recording are never replayed (CWE-346).
			c.Dropped["another site (not a chosen origin)"]++
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(e.Request.Method))
		if !methodRe.MatchString(method) {
			c.Dropped["bad method"]++
			continue
		}
		status := e.Response.Status
		if status < 200 || status > 599 {
			// 0 = blocked or failed in the browser; 1xx are not replayable.
			c.Dropped["no usable response status"]++
			continue
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		if len(path) > maxPathLen || strings.ContainsAny(path, "\x00\r\n") {
			c.Dropped["bad path"]++
			continue
		}
		body, ok := decodeBody(e.Response.Content.Text, e.Response.Content.Encoding, maxBody)
		if !ok {
			c.Dropped["body could not be decoded or is over the limit"]++
			continue
		}
		hdrs, redacted := replayable(e, origins)
		c.CookiesRedacted += redacted
		ent := Entry{Method: method, Path: path, Query: NormaliseQuery(u.RawQuery), HTTPS: u.Scheme == "https",
			Response: Response{Status: status, Headers: hdrs, Body: body}}
		if e.Request.PostData != nil && e.Request.PostData.Text != "" && len(e.Request.PostData.Text) <= maxReqBodyHash {
			ent.BodyHash = hashBody([]byte(e.Request.PostData.Text))
		}
		c.Entries = append(c.Entries, ent)
	}
	if len(c.Entries) == 0 {
		return nil, errors.New("labreplica: the capture has no usable entry for the chosen origin")
	}
	return c, nil
}

// chooseOrigins validates the given origins, or picks one: the host of the first HTML document, else the most
// frequent host. At most maxOrigins.
func chooseOrigins(entries []harEntry, given []string) ([]string, error) {
	if len(given) > 0 {
		if len(given) > maxOrigins {
			return nil, fmt.Errorf("labreplica: at most %d origins", maxOrigins)
		}
		out := make([]string, 0, len(given))
		for _, g := range given {
			h := NormaliseHost(g)
			if h == "" {
				return nil, errors.New("labreplica: an origin must be host or host:port (no scheme, path or user)")
			}
			out = append(out, h)
		}
		sort.Strings(out)
		return out, nil
	}
	counts := map[string]int{}
	first := ""
	for i := range entries {
		u, ok := parseURL(entries[i].Request.URL)
		if !ok {
			continue
		}
		h := NormaliseHost(u.Host)
		if h == "" {
			continue
		}
		counts[h]++
		if first == "" && strings.HasPrefix(strings.ToLower(entries[i].Response.Content.MimeType), "text/html") {
			first = h
		}
	}
	if first != "" {
		return []string{first}, nil
	}
	best, n := "", 0
	for h, k := range counts {
		if k > n || (k == n && h < best) {
			best, n = h, k
		}
	}
	if best == "" {
		return nil, errors.New("labreplica: the capture has no http or https entry")
	}
	return []string{best}, nil
}

// parseURL accepts absolute http(s) URLs without user info.
func parseURL(s string) (*url.URL, bool) {
	if len(s) > 8192 {
		return nil, false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" {
		return nil, false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false
	}
	return u, true
}

// NormaliseQuery sorts query parameters (by key, then value) so the same request recorded with parameters in a
// different order still matches. Unparseable queries are kept as they are.
func NormaliseQuery(q string) string {
	if q == "" {
		return ""
	}
	v, err := url.ParseQuery(q)
	if err != nil {
		return q
	}
	for k := range v {
		sort.Strings(v[k])
	}
	return v.Encode() // Encode sorts by key
}

// decodeBody returns the response body bytes: base64 (strict) or text.
func decodeBody(text, enc string, max int) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "":
		if len(text) > max {
			return nil, false
		}
		return []byte(text), true
	case "base64":
		if base64.StdEncoding.DecodedLen(len(text)) > max+3 {
			return nil, false
		}
		b, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || len(b) > max {
			return nil, false
		}
		return b, true
	default:
		return nil, false
	}
}

// replayable keeps the allow-listed response headers with safe names and values, rewrites same-origin Location
// headers to a path, drops cross-origin ones, and redacts Set-Cookie values. It returns the headers and how many
// cookie values were redacted.
func replayable(e *harEntry, origins []string) ([]Header, int) {
	var out []Header
	redacted := 0
	for _, h := range e.Response.Headers {
		if len(out) >= maxHeadersPerResp {
			break
		}
		name := strings.TrimSpace(h.Name)
		if strings.HasPrefix(name, ":") || !tokenRe.MatchString(name) {
			continue // HTTP/2 pseudo-headers and bad names
		}
		canon := canonical(name)
		if !replayHeaders[canon] {
			continue
		}
		val := h.Value
		// SECURITY: no CR, LF or NUL may reach the wire (CWE-113); oversize values are dropped.
		if len(val) > maxHeaderValue || strings.ContainsAny(val, "\r\n\x00") {
			continue
		}
		switch canon {
		case "Set-Cookie":
			v, ok := redactCookie(val)
			if !ok {
				continue
			}
			val = v
			redacted++
		case "Location":
			v, ok := localLocation(val, origins)
			if !ok {
				continue
			}
			val = v
		}
		out = append(out, Header{Name: canon, Value: val})
	}
	return out, redacted
}

// canonical returns the MIME canonical form of a header name (Content-Type) without importing net/textproto rules
// that would accept odd bytes; the name was already checked against tokenRe.
func canonical(name string) string {
	b := []byte(strings.ToLower(name))
	up := true
	for i, c := range b {
		if up && c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
		up = c == '-'
	}
	return string(b)
}

// redactCookie replaces the cookie's value with REDACTED and keeps its attributes.
// SECURITY: a recorded session cookie must never be replayed or written to a report (CWE-522, CWE-532).
func redactCookie(v string) (string, bool) {
	parts := strings.Split(v, ";")
	nv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(nv) != 2 || !tokenRe.MatchString(nv[0]) {
		return "", false
	}
	out := []string{nv[0] + "=REDACTED"}
	for _, a := range parts[1:] {
		a = strings.TrimSpace(a)
		if a != "" {
			out = append(out, a)
		}
	}
	return strings.Join(out, "; "), true
}

// localLocation keeps a relative Location as is and turns a same-origin absolute one into its path; any other host
// is dropped so the replica never redirects a tool to a real outside site.
func localLocation(v string, origins []string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return "", false
	}
	if u.Scheme == "" && u.Host == "" {
		if strings.HasPrefix(v, "//") {
			return "", false // scheme-relative = another host
		}
		return v, true
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	h := NormaliseHost(u.Host)
	for _, o := range origins {
		if h == o {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			if u.RawQuery != "" {
				p += "?" + u.RawQuery
			}
			return p, true
		}
	}
	return "", false
}

// hashBody is the SHA-256 hex of a request body, used only to tell recorded POSTs apart.
func hashBody(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("%x", s[:])
}
