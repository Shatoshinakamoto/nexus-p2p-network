// Package webrunner is the web runner of a volunteer node: the program that fetches a web page
// for a model, through the egress proxy and nothing else (docs/features/web-fetch.md; step 3 of
// docs/features/node-net-compose-desktop-design.md).
//
// fetch.go -- one GET of one page.
//
// Purpose: `web_fetch {url}` gives a model the text of a public page (documentation, a package
// index, an article). The fetch runs in its own container that sits on a Docker network without
// a route out; the only neighbour with one is the egress proxy (internal/egress), which refuses
// the volunteer's LAN, the host and metadata addresses.
//
// Inputs / trust boundary: the URL is written by a model (untrusted) inside a command the
// gateway signed. The answer comes from any server on the internet (untrusted). Output: status,
// media type, title, text, links; all untrusted data for whoever reads it.
//
// SECURITY:
//   - Every connection goes to the proxy: the proxy address is fixed at start (never read from
//     HTTP_PROXY of the environment), and the dialer refuses every other address, so a bug here
//     cannot open a direct connection (CWE-918; NIST SC-7, AC-4).
//   - GET only, no request body, no cookies, no credentials, no Referer; fixed headers. A URL of
//     at most 2048 bytes without user name, without a port other than the default, without an IP
//     address or a local name as host (CWE-918, CWE-200; OWASP LLM02).
//   - A redirect is followed only to the same site (the same host, or the same with "www."), never
//     from https to http, at most 5 times; a redirect to another host is reported, not followed,
//     so the caller's rule about new hosts cannot be walked around (CWE-601).
//   - Bounded: body bytes read, text returned, links, time for the whole fetch (CWE-400, CWE-770).
//     A compressed answer is bounded by the bytes read after decompression (CWE-409).
//   - TLS 1.2 or newer with certificate verification on (never turned off) (NIST SC-8, SC-13).
//   - Errors are fixed codes and sentences; no text of a page or of an error from below is echoed
//     (CWE-209).
//
// Dependencies: standard library; internal/egress for the host rules shared with the proxy.
package webrunner

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/egress"
)

// Version of the web runner, reported in its info record.
const Version = "0.3.0"

// MaxURLBytes is the longest URL a fetch accepts. SECURITY: a long URL is a way to carry data
// out (OWASP LLM02); 2048 holds every ordinary documentation address.
const MaxURLBytes = 2048

// Error codes of a fetch. Reason carries the proxy's own code for CodeRefused.
const (
	CodeInvalidURL  = "invalid_url"
	CodeRefused     = "refused"
	CodeTimeout     = "timeout"
	CodeUnreachable = "unreachable"
	CodeContentType = "unsupported_content_type"
	CodeRedirects   = "too_many_redirects"
)

// Error is a failed fetch: a fixed code, for some codes a reason (also a fixed word), and a
// fixed sentence.
type Error struct {
	Code    string `json:"code"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return "web fetch: " + e.Code }

func fetchErr(code, reason, msg string) *Error {
	return &Error{Code: code, Reason: reason, Message: msg}
}

// Limits bound one fetch. Zero values take the defaults of NewFetcher.
type Limits struct {
	MaxBodyBytes int64         // bytes of the answer that are read (after decompression); default 2 MiB
	MaxTextBytes int           // bytes of text returned; default 200 KiB
	MaxLinks     int           // links returned when asked for; default 40
	MaxRedirects int           // redirects followed on the same site; default 5
	Timeout      time.Duration // the whole fetch, redirects included; default 20 s
}

// Result is a fetched page.
type Result struct {
	URL         string `json:"url"`          // the address that answered (after redirects on the same site)
	Status      int    `json:"status"`       // HTTP status
	ContentType string `json:"content_type"` // media type without parameters
	Title       string `json:"title,omitempty"`
	Text        string `json:"text"`
	Links       []Link `json:"links,omitempty"`
	Format      string `json:"format,omitempty"` // "markdown" when the text is Markdown
	Bytes       int    `json:"bytes"`            // body bytes read
	Truncated   bool   `json:"truncated"`        // the body or the text was cut at a limit
	// RedirectTo is set when the server redirected to another host: that address was NOT fetched.
	RedirectTo string `json:"redirect_to,omitempty"`
}

// Fetcher fetches pages through one proxy. Create it with NewFetcher.
type Fetcher struct {
	Limits Limits
	proxy  string // host:port of the egress proxy
	client *http.Client
}

// proxyRefusal is the error the transport returns when the proxy refused a CONNECT.
type proxyRefusal struct{ code string }

func (p *proxyRefusal) Error() string { return "proxy refused: " + p.code }

// errNotProxy is returned by the dialer for any address but the proxy's.
var errNotProxy = errors.New("webrunner: only the proxy may be dialed")

// refusalCode returns the proxy's refusal code from a response header, or a generic word when
// the header is missing or not one of the proxy's short lower-case codes.
func refusalCode(h http.Header) string {
	c := h.Get(egress.RefusedHeader)
	if c == "" || len(c) > 40 {
		return "proxy"
	}
	for i := 0; i < len(c); i++ {
		if !(c[i] >= 'a' && c[i] <= 'z') && c[i] != '_' {
			return "proxy"
		}
	}
	return c
}

// NewFetcher returns a Fetcher that sends everything to the proxy at proxyAddr ("host:port").
//
// SECURITY: see the file header; the dialer below is the second lock on "proxy only".
func NewFetcher(proxyAddr string, lim Limits) (*Fetcher, error) {
	return NewFetcherDial(proxyAddr, lim, nil)
}

// NewFetcherDial is NewFetcher with the connection to the proxy made by dial instead of a TCP dialer.
// The brokered runner (internal/webbroker, ADR-057 NB7) uses it: inside p2p-nativebox it cannot open a
// socket, so the host hands it each proxy connection. A nil dial means TCP to proxyAddr.
//
// SECURITY: the "proxy only" check below still runs first, so a bug cannot send a request elsewhere
// through dial either (CWE-918).
func NewFetcherDial(proxyAddr string, lim Limits, dial func(ctx context.Context) (net.Conn, error)) (*Fetcher, error) {
	host, port, err := net.SplitHostPort(proxyAddr)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("the proxy address must be host:port")
	}
	if lim.MaxBodyBytes <= 0 {
		lim.MaxBodyBytes = 2 << 20
	}
	if lim.MaxTextBytes <= 0 {
		lim.MaxTextBytes = 200 << 10
	}
	if lim.MaxLinks <= 0 {
		lim.MaxLinks = 40
	}
	if lim.MaxRedirects <= 0 {
		lim.MaxRedirects = 5
	}
	if lim.Timeout <= 0 {
		lim.Timeout = 20 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		// SECURITY: a fixed proxy, not http.ProxyFromEnvironment: NO_PROXY or HTTP_PROXY in the
		// container's environment cannot route a request around it.
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// SECURITY: the transport only ever needs the proxy. Anything else is a bug or an
			// attack and is refused before a packet leaves (CWE-918).
			if addr != proxyAddr {
				return nil, errNotProxy
			}
			if dial != nil {
				return dial(ctx)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		// The proxy answers a refused CONNECT with a status and its code in a header.
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode != http.StatusOK {
				return &proxyRefusal{code: refusalCode(res.Header)}
			}
			return nil
		},
		// SECURITY: TLS 1.2+, certificates verified against the image's CA bundle (never
		// InsecureSkipVerify). Setting this field also keeps the transport on HTTP/1.1.
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  lim.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		// One connection per request: nothing of one fetch is reused by the next.
		DisableKeepAlives: true,
	}
	return &Fetcher{Limits: lim, proxy: proxyAddr, client: &http.Client{
		Transport: tr,
		// SECURITY: no cookie jar; redirects are judged one by one in Fetch.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// CheckURL validates a URL written by a model and returns it in a normal form (lower-case
// scheme and host, no default port, no fragment), or an Error with CodeInvalidURL.
//
// SECURITY: the proxy applies the host rules again; refusing here gives the model a clear answer
// and keeps bad targets away from the proxy at all (CWE-20, CWE-918).
func CheckURL(raw string) (*url.URL, *Error) {
	bad := func(reason, msg string) (*url.URL, *Error) { return nil, fetchErr(CodeInvalidURL, reason, msg) }
	if raw == "" || len(raw) > MaxURLBytes {
		return bad("length", "the URL must have 1 to 2048 characters")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] == 0x7f {
			return bad("characters", "the URL must not hold spaces or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return bad("format", "the URL is not valid; use the form https://host/path")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "https" && u.Scheme != "http" {
		return bad("scheme", "only https:// and http:// addresses can be fetched")
	}
	if u.User != nil {
		return bad("credentials", "a URL with a user name or password is not fetched")
	}
	if p := u.Port(); p != "" && !(u.Scheme == "https" && p == "443") && !(u.Scheme == "http" && p == "80") {
		return bad("port", "only the default ports are allowed (443 for https, 80 for http)")
	}
	host, ref := egress.NormalizeHost(u.Hostname())
	if ref != nil {
		switch ref.Code {
		case egress.CodeIPLiteral:
			return bad("ip_literal", "the host must be a name, not an IP address")
		case egress.CodeLocalName:
			return bad("local_name", "local and private names cannot be fetched; only public internet hosts")
		}
		return bad("host", "the host name is not valid")
	}
	u.Host = host
	u.Fragment, u.RawFragment = "", ""
	if len(u.String()) > MaxURLBytes {
		return bad("length", "the URL must have 1 to 2048 characters")
	}
	return u, nil
}

// sameSite reports whether a redirect from a to b stays on one site: the same host, or the same
// with or without a leading "www.".
func sameSite(a, b *url.URL) bool {
	x, y := a.Hostname(), b.Hostname()
	return x == y || x == "www."+y || y == "www."+x
}

// textType reports whether a media type is text this runner returns, and whether it is HTML.
func textType(mt string) (ok, isHTML bool) {
	switch {
	case mt == "text/html" || mt == "application/xhtml+xml":
		return true, true
	case strings.HasPrefix(mt, "text/"):
		return true, false
	case mt == "application/json" || mt == "application/xml" || mt == "application/yaml" || mt == "application/x-yaml" ||
		mt == "application/toml" || strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml"):
		return true, false
	}
	return false, false
}

// decodeText returns body as valid UTF-8. Latin-1 and Windows-1252 are converted byte by byte
// when the server names them; every other charset is read as UTF-8 with invalid bytes dropped.
func decodeText(body []byte, charset string) string {
	switch strings.ToLower(charset) {
	case "iso-8859-1", "latin1", "windows-1252", "cp1252", "iso8859-1":
		if !utf8.Valid(body) {
			r := make([]rune, len(body))
			for i, b := range body {
				r[i] = rune(b)
			}
			return string(r)
		}
	}
	return strings.ToValidUTF8(string(body), "")
}

// Options are what a caller asks of one page.
type Options struct {
	Links    bool // the page's links as well
	MaxLinks int  // 0: the runner's own limit; at most MaxLinksAsked
	Markdown bool // the page's shape kept as Markdown
}

// MaxLinksAsked is the most links a caller can ask for: enough to find the pages of a site.
const MaxLinksAsked = 1000

// Fetch gets one page. wantLinks asks for the page's links as well.
//
// Returns a Result (also for 4xx and 5xx answers: the status tells the model what happened) or
// an Error with a fixed code. A redirect to another host ends the fetch with RedirectTo set.
func (f *Fetcher) Fetch(ctx context.Context, raw string, wantLinks bool) (*Result, *Error) {
	return f.FetchAs(ctx, raw, Options{Links: wantLinks})
}

// FetchAs is Fetch with more to choose.
func (f *Fetcher) FetchAs(ctx context.Context, raw string, opt Options) (*Result, *Error) {
	u, ferr := CheckURL(raw)
	if ferr != nil {
		return nil, ferr
	}
	ctx, cancel := context.WithTimeout(ctx, f.Limits.Timeout)
	defer cancel()
	for hop := 0; ; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, fetchErr(CodeInvalidURL, "format", "the URL is not valid; use the form https://host/path")
		}
		// SECURITY: fixed headers only. No cookie, no Authorization, no Referer; the User-Agent
		// names the tool and carries nothing about the project, the user or the node (CWE-200).
		req.Header.Set("User-Agent", "p2p-ai-web-fetch/"+Version)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,text/plain,text/markdown,application/json;q=0.9,*/*;q=0.1")
		req.Header.Set("Accept-Language", "en")
		res, err := f.client.Do(req)
		if err != nil {
			var pr *proxyRefusal
			switch {
			case errors.As(err, &pr):
				return nil, fetchErr(CodeRefused, pr.code, "the node's egress proxy refused this host")
			case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
				return nil, fetchErr(CodeTimeout, "", "the page did not answer in time")
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fetchErr(CodeTimeout, "", "the page did not answer in time")
			}
			return nil, fetchErr(CodeUnreachable, "", "the page could not be reached")
		}
		if res.Header.Get(egress.RefusedHeader) != "" && res.StatusCode >= 400 {
			// A plain http:// request the proxy refused (it answers itself, with its code).
			code := refusalCode(res.Header)
			res.Body.Close()
			return nil, fetchErr(CodeRefused, code, "the node's egress proxy refused this host")
		}
		if loc := res.Header.Get("Location"); loc != "" && (res.StatusCode == 301 || res.StatusCode == 302 ||
			res.StatusCode == 303 || res.StatusCode == 307 || res.StatusCode == 308) {
			res.Body.Close()
			next, perr := u.Parse(loc)
			if perr != nil {
				return &Result{URL: u.String(), Status: res.StatusCode}, nil
			}
			next, cerr := CheckURL(next.String())
			if cerr != nil {
				// The target is not a URL this runner would fetch: say that a redirect happened, not where to.
				return &Result{URL: u.String(), Status: res.StatusCode}, nil
			}
			// SECURITY: another host, or a step down from https to http, is reported and not
			// followed (CWE-601); the caller decides, with its own rule for new hosts.
			if !sameSite(u, next) || (u.Scheme == "https" && next.Scheme == "http") {
				return &Result{URL: u.String(), Status: res.StatusCode, RedirectTo: next.String()}, nil
			}
			if hop >= f.Limits.MaxRedirects {
				return nil, fetchErr(CodeRedirects, "", "the page redirected too many times")
			}
			u = next
			continue
		}
		out, ferr := f.read(res, u, opt)
		res.Body.Close()
		if ferr != nil && ctx.Err() != nil {
			return nil, fetchErr(CodeTimeout, "", "the page did not answer in time")
		}
		return out, ferr
	}
}

// read turns an answer into a Result: checks the media type, reads at most MaxBodyBytes and
// makes text of it.
func (f *Fetcher) read(res *http.Response, u *url.URL, opt Options) (*Result, *Error) {
	out := &Result{URL: u.String(), Status: res.StatusCode}
	mt, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil {
		mt = ""
	}
	out.ContentType = mt
	ok, isHTML := textType(mt)
	if !ok {
		if res.StatusCode >= 400 || res.StatusCode == http.StatusNoContent {
			return out, nil // an error or empty answer: the status says it
		}
		// SECURITY: files that are not text (archives, images, programs) are not downloaded.
		return nil, fetchErr(CodeContentType, "", "the address does not return text or HTML")
	}
	if res.Header.Get("Content-Encoding") != "" {
		// The transport undoes gzip itself and then removes this header. What is left is a
		// compression this runner did not ask for and does not read (CWE-409: nothing is unpacked blindly).
		return nil, fetchErr(CodeContentType, "encoding", "the page is compressed in a way this tool does not read")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, f.Limits.MaxBodyBytes+1))
	if err != nil && len(body) == 0 {
		return nil, fetchErr(CodeUnreachable, "", "the page could not be read")
	}
	if int64(len(body)) > f.Limits.MaxBodyBytes {
		body, out.Truncated = body[:f.Limits.MaxBodyBytes], true
	}
	out.Bytes = len(body)
	src := decodeText(body, params["charset"])
	var cut bool
	if isHTML {
		links := 0
		if opt.Links {
			links = f.Limits.MaxLinks
			if opt.MaxLinks > 0 {
				links = min(opt.MaxLinks, MaxLinksAsked)
			}
		}
		out.Title, out.Text, out.Links, cut = htmlToText(src, u, f.Limits.MaxTextBytes, links, opt.Markdown)
		if opt.Markdown {
			out.Format = "markdown"
		}
	} else {
		out.Text, cut = PlainText(src, f.Limits.MaxTextBytes)
	}
	out.Truncated = out.Truncated || cut
	return out, nil
}
