package webrunner

// fetch_test.go: the fetcher (fetch.go), the routing table check (route.go) and the socket API
// (server.go).
//
// The fetcher is tested against the real egress proxy (internal/egress) with a fake DNS and a
// fake network behind it, so the refusals a model will see are the proxy's own: no test opens a
// connection to the internet. Upstream servers are local httptest servers; the TLS one uses the
// httptest certificate, which is valid for the name example.com.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/egress"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// fakeDNS answers names with fixed addresses; an unknown name does not resolve.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string]string
}

// set gives name the address addr.
func (d *fakeDNS) set(name, addr string) {
	d.mu.Lock()
	d.answers[name] = addr
	d.mu.Unlock()
}

func (d *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	a, ok := d.answers[strings.TrimSuffix(host, ".")]
	d.mu.Unlock()
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

// fakeNet maps "address:port" the proxy dials to a local test server and records every dial.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]string
	dials  []string
}

func (f *fakeNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, address)
	to, ok := f.routes[address]
	f.mu.Unlock()
	// The real dialer's guard runs here too, so a test cannot pass with an address it would refuse.
	if err := egress.PublicControl(network, address, nil); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

type world struct {
	t     *testing.T
	dns   *fakeDNS
	net   *fakeNet
	proxy *httptest.Server
	f     *Fetcher
}

// newWorld starts an egress proxy (mode open unless docsHosts is set) and a Fetcher that uses it.
func newWorld(t *testing.T, docsHosts string, lim Limits) *world {
	t.Helper()
	w := &world{t: t, dns: &fakeDNS{answers: map[string]string{}}, net: &fakeNet{routes: map[string]string{}}}
	cfg := egress.Config{Policy: egress.Policy{Mode: egress.ModeOpen}, Resolver: w.dns, Dial: w.net.dial,
		RatePerMinute: 6000, Logf: func(string, ...any) {}}
	if docsHosts != "" {
		allow, err := egress.ParseHostList(docsHosts)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Policy = egress.Policy{Mode: egress.ModeDocs, Allow: allow}
	}
	p, err := egress.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.proxy = httptest.NewServer(p)
	t.Cleanup(w.proxy.Close)
	if lim.Timeout == 0 {
		lim.Timeout = 5 * time.Second
	}
	f, err := NewFetcher(w.proxy.Listener.Addr().String(), lim)
	if err != nil {
		t.Fatal(err)
	}
	w.f = f
	return w
}

// site gives name a public address and routes that address and port to a local server.
func (w *world) site(name, addr string, port int, upstream *httptest.Server) {
	w.dns.set(name, addr)
	w.net.mu.Lock()
	w.net.routes[netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port)).String()] = upstream.Listener.Addr().String()
	w.net.mu.Unlock()
}

// trust makes the fetcher accept the certificate of a local TLS test server.
func (w *world) trust(srv *httptest.Server) {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	w.f.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
}

func (w *world) dialed() []string {
	w.net.mu.Lock()
	defer w.net.mu.Unlock()
	return append([]string(nil), w.net.dials...)
}

func TestCheckURL(t *testing.T) {
	good := map[string]string{
		"https://Docs.Example.org/a/b?q=1#frag": "https://docs.example.org/a/b?q=1",
		"http://example.org":                    "http://example.org",
		"HTTPS://example.org:443/x":             "https://example.org/x",
		"http://example.org:80/":                "http://example.org/",
		"https://xn--bcher-kva.example/":        "https://xn--bcher-kva.example/",
		"https://example.org./x":                "https://example.org/x",
	}
	for in, want := range good {
		u, err := CheckURL(in)
		if err != nil || u.String() != want {
			t.Errorf("CheckURL(%q) = %v, %v; want %q", in, u, err, want)
		}
	}
	bad := map[string]string{
		"": "length",
		"https://example.org/" + strings.Repeat("a", 2100): "length",
		"https://example.org/a b":                          "characters",
		"https://example.org/\nHost: x":                    "characters",
		"ftp://example.org/":                               "scheme",
		"file:///etc/passwd":                               "scheme",
		"javascript:alert(1)":                              "format",
		"example.org/x":                                    "scheme",
		"//example.org/x":                                  "scheme",
		"https://user:pw@example.org/":                     "credentials",
		"https://user@example.org/":                        "credentials",
		"https://example.org:8443/":                        "port",
		"http://example.org:443/":                          "port",
		"https://example.org:80/":                          "port",
		"http://127.0.0.1/":                                "ip_literal",
		"http://169.254.169.254/latest/meta-data/":         "ip_literal",
		"http://[::1]/":                                    "ip_literal",
		"http://2130706433/":                               "ip_literal",
		"http://0x7f.0.0.1/":                               "ip_literal",
		"http://localhost/":                                "local_name",
		"http://router/":                                   "local_name",
		"http://nas.local/":                                "local_name",
		"http://printer.lan/":                              "local_name",
		"https://exa_mple.org/":                            "host",
		"https:///path":                                    "host",
	}
	for in, reason := range bad {
		u, err := CheckURL(in)
		if err == nil || err.Code != CodeInvalidURL || err.Reason != reason {
			t.Errorf("CheckURL(%.60q) = %v, %+v; want invalid_url/%s", in, u, err, reason)
		}
	}
}

func TestFetchHTMLOverTLS(t *testing.T) {
	var got http.Header
	var gotMethod string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotMethod = r.Header.Clone(), r.Method
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>Guide</title></head><body><h1>Hello</h1><p>World <a href="/next">next</a></p></body></html>`)
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("example.com", "93.184.216.34", 443, up)
	w.trust(up)
	res, err := w.f.Fetch(context.Background(), "https://example.com/guide?x=1#top", true)
	if err != nil {
		t.Fatalf("fetch: %+v", err)
	}
	if res.Status != 200 || res.Title != "Guide" || res.Text != "# Hello\n\nWorld next" || res.ContentType != "text/html" ||
		res.URL != "https://example.com/guide?x=1" || res.Truncated || res.Bytes == 0 {
		t.Errorf("result = %+v", res)
	}
	if len(res.Links) != 1 || res.Links[0] != (Link{"next", "https://example.com/next"}) {
		t.Errorf("links = %+v", res.Links)
	}
	// SECURITY: what leaves the runner: GET, fixed headers, nothing that identifies or authenticates.
	if gotMethod != "GET" || got.Get("User-Agent") != "p2p-ai-web-fetch/"+Version {
		t.Errorf("method %s, user agent %q", gotMethod, got.Get("User-Agent"))
	}
	for _, h := range []string{"Cookie", "Authorization", "Referer", "Proxy-Authorization", "X-Forwarded-For", "Origin"} {
		if got.Get(h) != "" {
			t.Errorf("header %s was sent: %q", h, got.Get(h))
		}
	}
	// The only address the proxy dialed is the one it resolved and judged.
	if d := w.dialed(); len(d) != 1 || d[0] != "93.184.216.34:443" {
		t.Errorf("dials = %v", d)
	}
	// Without links asked for, none are returned.
	res, err = w.f.Fetch(context.Background(), "https://example.com/guide", false)
	if err != nil || len(res.Links) != 0 {
		t.Errorf("links without asking: %+v %+v", res, err)
	}
}

func TestFetchPlainHTTPAndTypes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, "{\"a\": 1}\r\n")
		case "/latin1":
			w.Header().Set("Content-Type", "text/plain; charset=ISO-8859-1")
			_, _ = w.Write([]byte{'c', 'a', 'f', 0xe9})
		case "/brotli":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte{0x1b, 0x03, 0x00})
		case "/gzip":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(strings.Repeat("A", 4<<20))) // 4 MiB of text in about 4 KiB
			_ = zw.Close()
		case "/zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write([]byte("PK\x03\x04"))
		case "/notype":
			w.Header()["Content-Type"] = nil
			_, _ = w.Write([]byte{0, 1, 2})
		case "/missing":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			fmt.Fprint(w, "<h1>Not found</h1>")
		case "/missing-binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(500)
		case "/cookie":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1"})
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "cookie="+r.Header.Get("Cookie"))
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, strings.Repeat("0123456789\n", 20000))
		}
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{MaxBodyBytes: 100 << 10, MaxTextBytes: 50 << 10})
	w.site("docs.example.org", "93.184.216.34", 80, up)
	get := func(path string) (*Result, *Error) {
		return w.f.Fetch(context.Background(), "http://docs.example.org"+path, false)
	}
	if res, err := get("/json"); err != nil || res.Text != `{"a": 1}` || res.ContentType != "application/json" {
		t.Errorf("json: %+v %+v", res, err)
	}
	if res, err := get("/latin1"); err != nil || res.Text != "caf\u00e9" {
		t.Errorf("latin1: %+v %+v", res, err)
	}
	// A compression the runner did not ask for is not read; gzip is undone and bounded after unpacking.
	if res, err := get("/brotli"); err == nil || err.Code != CodeContentType || err.Reason != "encoding" {
		t.Errorf("brotli: %+v %+v", res, err)
	}
	if res, err := get("/gzip"); err != nil || !res.Truncated || res.Bytes != 100<<10 || len(res.Text) > 50<<10 {
		t.Errorf("gzip bomb: %+v", err)
	}
	if res, err := get("/zip"); err == nil || err.Code != CodeContentType {
		t.Errorf("zip: %+v %+v", res, err)
	}
	if res, err := get("/notype"); err == nil || err.Code != CodeContentType {
		t.Errorf("no content type: %+v %+v", res, err)
	}
	if res, err := get("/missing"); err != nil || res.Status != 404 || res.Text != "# Not found" {
		t.Errorf("404: %+v %+v", res, err)
	}
	if res, err := get("/missing-binary"); err != nil || res.Status != 500 || res.Text != "" {
		t.Errorf("500 without text: %+v %+v", res, err)
	}
	// SECURITY: no cookie jar: a cookie set by one answer is not sent with the next request.
	if _, err := get("/cookie"); err != nil {
		t.Fatalf("cookie: %+v", err)
	}
	if res, err := get("/cookie"); err != nil || res.Text != "cookie=" {
		t.Errorf("a cookie was kept: %+v %+v", res, err)
	}
	// Limits: the body is cut at MaxBodyBytes, the text at MaxTextBytes.
	if res, err := get("/big"); err != nil || !res.Truncated || res.Bytes != 100<<10 || len(res.Text) > 50<<10 {
		t.Errorf("big: bytes=%d text=%d truncated=%v err=%+v", res.Bytes, len(res.Text), res.Truncated, err)
	}
}

func TestFetchRedirects(t *testing.T) {
	hits := map[string]int{}
	var mu sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Host+r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/middle", http.StatusFound)
		case "/middle":
			http.Redirect(w, r, "http://www.docs.example.org/end", http.StatusMovedPermanently)
		case "/end":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "arrived")
		case "/away":
			http.Redirect(w, r, "http://other.example.net/landing?token=abc", http.StatusFound)
		case "/to-lan":
			http.Redirect(w, r, "http://192.168.1.1/admin", http.StatusFound)
		case "/to-file":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(302)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/landing":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "other site")
		}
	})
	up := httptest.NewServer(handler)
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("docs.example.org", "93.184.216.34", 80, up)
	w.site("www.docs.example.org", "93.184.216.35", 80, up)
	w.site("other.example.net", "93.184.216.36", 80, up)
	ctx := context.Background()

	// The same site (and its www. form) is followed.
	res, err := w.f.Fetch(ctx, "http://docs.example.org/start", false)
	if err != nil || res.Text != "arrived" || res.URL != "http://www.docs.example.org/end" || res.RedirectTo != "" {
		t.Errorf("same site: %+v %+v", res, err)
	}
	// SECURITY: another host is reported, not fetched (CWE-601).
	res, err = w.f.Fetch(ctx, "http://docs.example.org/away", false)
	if err != nil || res.Status != 302 || res.RedirectTo != "http://other.example.net/landing?token=abc" || res.Text != "" {
		t.Errorf("other host: %+v %+v", res, err)
	}
	if hits["other.example.net/landing"] != 0 {
		t.Error("the redirect to another host was followed")
	}
	// A redirect to an address the runner would never fetch is not even named.
	for _, p := range []string{"/to-lan", "/to-file"} {
		res, err = w.f.Fetch(ctx, "http://docs.example.org"+p, false)
		if err != nil || res.Status != 302 || res.RedirectTo != "" {
			t.Errorf("%s: %+v %+v", p, res, err)
		}
	}
	// A loop ends after the limit.
	if res, err = w.f.Fetch(ctx, "http://docs.example.org/loop", false); err == nil || err.Code != CodeRedirects {
		t.Errorf("loop: %+v %+v", res, err)
	}
	if n := hits["docs.example.org/loop"]; n != 6 {
		t.Errorf("loop was requested %d times, want 6 (the first request and 5 redirects)", n)
	}
}

// A redirect from https to http on the same host is a step down and is not followed.
func TestFetchRedirectDowngrade(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/plain", http.StatusFound)
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("example.com", "93.184.216.34", 443, up)
	w.trust(up)
	res, err := w.f.Fetch(context.Background(), "https://example.com/secure", false)
	if err != nil || res.RedirectTo != "http://example.com/plain" || res.Status != 302 {
		t.Errorf("downgrade: %+v %+v", res, err)
	}
	if d := w.dialed(); len(d) != 1 {
		t.Errorf("dials = %v", d)
	}
}

// The refusals of the real proxy arrive as code "refused" with the proxy's own reason.
func TestFetchRefusedByProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("upstream was reached") }))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	// Names that resolve to the volunteer's LAN, the host, a metadata address.
	w.dns.set("lan.example.org", "192.168.1.10")
	w.dns.set("loop.example.org", "127.0.0.1")
	w.dns.set("meta.example.org", "169.254.169.254")
	w.dns.set("v6.example.org", "fd00::1")
	for _, u := range []string{"https://lan.example.org/", "http://lan.example.org/", "https://loop.example.org/x",
		"http://meta.example.org/latest/meta-data/", "https://v6.example.org/"} {
		res, err := w.f.Fetch(context.Background(), u, false)
		if err == nil || err.Code != CodeRefused || err.Reason != egress.CodePrivate {
			t.Errorf("%s: %+v %+v; want refused/private_address", u, res, err)
		}
	}
	if res, err := w.f.Fetch(context.Background(), "https://nowhere.example.org/", false); err == nil || err.Code != CodeRefused || err.Reason != egress.CodeResolve {
		t.Errorf("unknown name: %+v %+v", res, err)
	}
	if d := w.dialed(); len(d) != 0 {
		t.Errorf("the proxy dialed %v", d)
	}
	// Mode docs: a host that is not on the list.
	wd := newWorld(t, "docs.example.org", Limits{})
	wd.site("docs.example.org", "93.184.216.34", 80, up)
	wd.site("blog.example.net", "93.184.216.35", 443, up)
	for _, u := range []string{"https://blog.example.net/post", "http://blog.example.net/post"} {
		if res, err := wd.f.Fetch(context.Background(), u, false); err == nil || err.Code != CodeRefused || err.Reason != egress.CodeHostNotListed {
			t.Errorf("%s: %+v %+v; want refused/host_not_listed", u, res, err)
		}
	}
	if d := wd.dialed(); len(d) != 0 {
		t.Errorf("the proxy dialed %v", d)
	}
}

// SECURITY: the transport can dial the proxy and nothing else, whatever asks it to.
func TestFetcherDialsOnlyTheProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached without the proxy") }))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	tr := w.f.client.Transport.(*http.Transport)
	if _, err := tr.DialContext(context.Background(), "tcp", up.Listener.Addr().String()); !errors.Is(err, errNotProxy) {
		t.Errorf("a direct dial gave %v", err)
	}
	c, err := tr.DialContext(context.Background(), "tcp", w.proxy.Listener.Addr().String())
	if err != nil {
		t.Fatalf("the proxy could not be dialed: %v", err)
	}
	c.Close()
	// The proxy setting does not come from the environment.
	t.Setenv("HTTP_PROXY", "http://"+up.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", "http://"+up.Listener.Addr().String())
	t.Setenv("NO_PROXY", "*")
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	pu, err := tr.Proxy(req)
	if err != nil || pu == nil || pu.Host != w.proxy.Listener.Addr().String() {
		t.Errorf("proxy for a request = %v, %v", pu, err)
	}
	if _, err := NewFetcher("no-port", Limits{}); err == nil {
		t.Error("a proxy address without a port was accepted")
	}
}

func TestFetchTimeoutAndUnreachable(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	defer close(release)
	w := newWorld(t, "", Limits{Timeout: 300 * time.Millisecond})
	w.site("slow.example.org", "93.184.216.34", 80, up)
	start := time.Now()
	res, err := w.f.Fetch(context.Background(), "http://slow.example.org/", false)
	if err == nil || err.Code != CodeTimeout {
		t.Errorf("slow: %+v %+v", res, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the timeout took %v", d)
	}
	// A public address where nothing listens: the proxy says connect_failed.
	w.dns.set("down.example.org", "93.184.216.99")
	if res, err := w.f.Fetch(context.Background(), "http://down.example.org/", false); err == nil || err.Code != CodeRefused || err.Reason != egress.CodeConnect {
		t.Errorf("down: %+v %+v", res, err)
	}
	// A certificate the runner does not trust is "unreachable": TLS verification is never skipped.
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached with an untrusted certificate") }))
	defer tlsUp.Close()
	w.site("example.com", "93.184.216.40", 443, tlsUp)
	if res, err := w.f.Fetch(context.Background(), "https://example.com/", false); err == nil || err.Code != CodeUnreachable {
		t.Errorf("untrusted certificate: %+v %+v", res, err)
	}
}

func TestRoutingTableCheck(t *testing.T) {
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	internal := head + "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	bridged := head + "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" + "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	down := head + "eth0\t00000000\t010011AC\t0002\t0\t0\t0\t00000000\t0\t0\t0\n"
	if hasDefaultRouteV4(internal) || hasDefaultRouteV4("") || hasDefaultRouteV4(head) || hasDefaultRouteV4(down) {
		t.Error("a default route was seen where there is none")
	}
	if !hasDefaultRouteV4(bridged) {
		t.Error("the default route of an ordinary bridge network was not seen")
	}
	zero := strings.Repeat("0", 32)
	unreachable := zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200       lo\n"
	local := "fe800000000000000000000000000000 40 " + zero + " 00 " + zero + " 00000100 00000001 00000000 00000001     eth0\n"
	routed := zero + " 00 " + zero + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"
	if hasDefaultRouteV6(unreachable+local) || hasDefaultRouteV6("") {
		t.Error("an IPv6 default route was seen where there is none")
	}
	if !hasDefaultRouteV6(unreachable + local + routed) {
		t.Error("the IPv6 default route was not seen")
	}
}

// --- the socket API ---

type signer struct {
	id   string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newSigner(t testing.TB) *signer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{id: "gw-test", priv: priv, pub: pub}
}

// envelope signs cmd as the gateway would.
func (g *signer) envelope(cmd map[string]any) *node.Envelope {
	payload, _ := json.Marshal(cmd)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	now := time.Now().Unix()
	sig := ed25519.Sign(g.priv, node.EnvelopeBytes(g.id, now, now+60, nonce, payload))
	return &node.Envelope{PayloadB64: base64.StdEncoding.EncodeToString(payload), SignatureHex: hex.EncodeToString(sig),
		GatewayID: g.id, IssuedAtUnix: now, ExpiresAtUnix: now + 60, NonceHex: hex.EncodeToString(nonce)}
}

func fetchCmd(url string, links bool) map[string]any {
	return map[string]any{"type": "web_fetch", "command_id": "c1",
		"web_fetch": map[string]any{"request_id": "wf_0123456789abcdef", "url": url, "links": links, "origin": "owner"}}
}

func postEnvelope(t *testing.T, base string, env *node.Envelope) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"envelope": env})
	res, err := http.Post(base+"/v1/web/fetch", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return res.StatusCode, m
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func TestServerFetchAndRefusals(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<title>T</title><p>page text</p><a href="/a">A</a>`)
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("docs.example.org", "93.184.216.34", 80, up)
	g := newSigner(t)
	var logs []string
	var logMu sync.Mutex
	srv := NewServer(w.f, node.NewEnvelopeVerifier(g.id, g.pub), "internal", 2)
	srv.Logf = func(format string, args ...any) {
		logMu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		logMu.Unlock()
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Info.
	res, err := http.Get(ts.URL + "/v1/web/info")
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(res.Body).Decode(&info)
	res.Body.Close()
	if info["version"] != Version || info["network"] != "internal" || fmt.Sprint(info["tools"]) != "[web_fetch]" {
		t.Errorf("info = %v", info)
	}
	if NewServer(w.f, nil, "", 1).Info()["network"] != "direct" {
		t.Error("an unproven network is not reported as direct")
	}

	// A signed fetch.
	env := g.envelope(fetchCmd("http://docs.example.org/page?secret=project-text", true))
	status, m := postEnvelope(t, ts.URL, env)
	r, _ := m["result"].(map[string]any)
	if status != 200 || m["ok"] != true || r["text"] != "page text\n\nA" || r["title"] != "T" || r["status"] != 200.0 {
		t.Fatalf("fetch: %d %v", status, m)
	}
	if l, _ := r["links"].([]any); len(l) != 1 {
		t.Errorf("links = %v", r["links"])
	}
	// SECURITY: each envelope once (CWE-294).
	if status, m = postEnvelope(t, ts.URL, env); status != 403 || errCode(m) != "replay" {
		t.Errorf("replay: %d %v", status, m)
	}
	// SECURITY: only the gateway's signature counts (CWE-345).
	other := newSigner(t)
	other.id = g.id
	if status, m = postEnvelope(t, ts.URL, other.envelope(fetchCmd("http://docs.example.org/", false))); status != 403 || errCode(m) != "unauthenticated" {
		t.Errorf("wrong key: %d %v", status, m)
	}
	stranger := newSigner(t)
	stranger.id = "another-gateway"
	if status, m = postEnvelope(t, ts.URL, stranger.envelope(fetchCmd("http://docs.example.org/", false))); status != 403 || errCode(m) != "permission_denied" {
		t.Errorf("wrong gateway: %d %v", status, m)
	}
	tampered := g.envelope(fetchCmd("http://docs.example.org/", false))
	forged, _ := json.Marshal(fetchCmd("http://docs.example.org/other", false))
	tampered.PayloadB64 = base64.StdEncoding.EncodeToString(forged)
	if status, m = postEnvelope(t, ts.URL, tampered); status != 403 || errCode(m) != "unauthenticated" {
		t.Errorf("changed payload: %d %v", status, m)
	}
	// Another command type, a missing id, a URL that is not a string.
	if status, m = postEnvelope(t, ts.URL, g.envelope(map[string]any{"type": "run_job", "run_job": map[string]any{}})); status != 400 || errCode(m) != "invalid_argument" {
		t.Errorf("run_job: %d %v", status, m)
	}
	noID := fetchCmd("http://docs.example.org/", false)
	noID["web_fetch"].(map[string]any)["request_id"] = "x; rm -rf"
	if status, m = postEnvelope(t, ts.URL, g.envelope(noID)); status != 400 || errCode(m) != "invalid_argument" {
		t.Errorf("bad request id: %d %v", status, m)
	}
	notString := fetchCmd("", false)
	notString["web_fetch"].(map[string]any)["url"] = []any{"http://docs.example.org/"}
	if status, m = postEnvelope(t, ts.URL, g.envelope(notString)); status != 400 || errCode(m) != "invalid_argument" {
		t.Errorf("url not a string: %d %v", status, m)
	}
	// Fetch errors keep their code and reason.
	if status, m = postEnvelope(t, ts.URL, g.envelope(fetchCmd("http://169.254.169.254/latest/meta-data/", false))); status != 400 || errCode(m) != CodeInvalidURL {
		t.Errorf("metadata address: %d %v", status, m)
	}
	w.dns.set("lan.example.org", "10.0.0.5")
	status, m = postEnvelope(t, ts.URL, g.envelope(fetchCmd("https://lan.example.org/router?admin=1", false)))
	if e, _ := m["error"].(map[string]any); status != 403 || e["code"] != CodeRefused || e["reason"] != egress.CodePrivate {
		t.Errorf("lan: %d %v", status, m)
	}
	// Not an envelope, a body that is too large, another route.
	if res, err := http.Post(ts.URL+"/v1/web/fetch", "application/json", strings.NewReader(`{"url": "http://docs.example.org/"}`)); err != nil || res.StatusCode != 400 {
		t.Errorf("no envelope: %v %v", res, err)
	}
	big := `{"envelope": {"payload_b64": "` + strings.Repeat("A", 64<<10) + `"}}`
	if res, err := http.Post(ts.URL+"/v1/web/fetch", "application/json", strings.NewReader(big)); err != nil || res.StatusCode != 400 {
		t.Errorf("large body: %v %v", res, err)
	}
	if res, err := http.Get(ts.URL + "/v1/web/fetch"); err != nil || res.StatusCode != 404 {
		t.Errorf("GET on fetch: %v %v", res, err)
	}

	// SECURITY: the log names hosts only; no path, no query, no refused URL (CWE-532).
	logMu.Lock()
	all := strings.Join(logs, "\n")
	logMu.Unlock()
	for _, bad := range []string{"secret", "project-text", "/page", "admin", "router", "169.254", "meta-data"} {
		if strings.Contains(all, bad) {
			t.Errorf("the log holds %q:\n%s", bad, all)
		}
	}
	for _, want := range []string{"host=docs.example.org outcome=ok status=200", "host=lan.example.org outcome=refused reason=private_address", "host=- outcome=invalid_url"} {
		if !strings.Contains(all, want) {
			t.Errorf("the log lacks %q:\n%s", want, all)
		}
	}
}

// The options "format" and "max_links" of a signed command: honoured, bounded, and ignored when they make no sense.
func TestServerFormatAndLinks(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<h2>Head</h2>")
		for i := range 60 {
			fmt.Fprintf(w, `<a href="/p%d">page %d</a> `, i, i)
		}
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("docs.example.org", "93.184.216.34", 80, up)
	g := newSigner(t)
	srv := NewServer(w.f, node.NewEnvelopeVerifier(g.id, g.pub), "internal", 2)
	srv.Logf = func(string, ...any) {}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	ask := func(opts map[string]any) map[string]any {
		t.Helper()
		cmd := fetchCmd("http://docs.example.org/", true)
		for k, v := range opts {
			cmd["web_fetch"].(map[string]any)[k] = v
		}
		status, m := postEnvelope(t, ts.URL, g.envelope(cmd))
		if status != 200 {
			t.Fatalf("%v: %d %v", opts, status, m)
		}
		return m["result"].(map[string]any)
	}
	r := ask(map[string]any{"format": "markdown", "max_links": 50})
	if r["format"] != "markdown" || !strings.Contains(r["text"].(string), "## Head") || len(r["links"].([]any)) != 50 {
		t.Errorf("%v", r)
	}
	for _, o := range []map[string]any{nil, {"max_links": 100000}, {"max_links": -1}, {"max_links": "50"}, {"format": "exe"}} {
		if r = ask(o); r["format"] == "markdown" || len(r["links"].([]any)) != 40 {
			t.Errorf("%v: %v links, format %v", o, len(r["links"].([]any)), r["format"])
		}
	}
}

func TestServerBusy(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan struct{}, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-hold
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "done")
	}))
	defer up.Close()
	w := newWorld(t, "", Limits{})
	w.site("docs.example.org", "93.184.216.34", 80, up)
	g := newSigner(t)
	srv := NewServer(w.f, node.NewEnvelopeVerifier(g.id, g.pub), "internal", 1)
	srv.Logf = func(string, ...any) {}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	first := make(chan int, 1)
	go func() {
		status, _ := postEnvelope(t, ts.URL, g.envelope(fetchCmd("http://docs.example.org/slow", false)))
		first <- status
	}()
	<-entered
	if status, m := postEnvelope(t, ts.URL, g.envelope(fetchCmd("http://docs.example.org/second", false))); status != 429 || errCode(m) != "resource_exhausted" {
		t.Errorf("second fetch while busy: %d %v", status, m)
	}
	close(hold)
	if status := <-first; status != 200 {
		t.Errorf("first fetch: %d", status)
	}
}
