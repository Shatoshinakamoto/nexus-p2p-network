package egress

// proxy_test.go: the proxy end to end, with a fake resolver and a fake dialer in place of the
// internet. The fake dialer records every address the proxy connects to, so the tests can prove
// that a refused request never opened a connection and that an allowed one went to exactly the
// address that was judged (DNS rebinding, CWE-367; SSRF, CWE-918).

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS answers from a table; a name may have a queue of answers (first lookup, second ...).
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][][]string
	lookups map[string]int
}

func (d *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lookups == nil {
		d.lookups = map[string]int{}
	}
	n := d.lookups[host]
	d.lookups[host]++
	q := d.answers[host]
	if len(q) == 0 {
		return nil, errors.New("no such host")
	}
	if n >= len(q) {
		n = len(q) - 1
	}
	var out []netip.Addr
	for _, s := range q[n] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func (d *fakeDNS) count(host string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lookups[host]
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
	if err := PublicControl(network, address, nil); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (f *fakeNet) dialed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dials...)
}

type env struct {
	t     *testing.T
	dns   *fakeDNS
	net   *fakeNet
	proxy *Proxy
	srv   *httptest.Server
	logs  []string
	logMu sync.Mutex
	now   time.Time
	nowMu sync.Mutex
}

func (e *env) clock() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *env) logText() string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return strings.Join(e.logs, "\n")
}

// newEnv starts a proxy in mode open (unless change says otherwise) behind a test listener.
func newEnv(t *testing.T, change func(*Config)) *env {
	t.Helper()
	e := &env{t: t, dns: &fakeDNS{answers: map[string][][]string{}}, net: &fakeNet{routes: map[string]string{}},
		now: time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)}
	cfg := Config{Policy: Policy{Mode: ModeOpen}, Resolver: e.dns, Dial: e.net.dial, Now: e.clock,
		MaxConnTime: 10 * time.Second,
		Logf: func(format string, args ...any) {
			e.logMu.Lock()
			e.logs = append(e.logs, fmt.Sprintf(format, args...))
			e.logMu.Unlock()
		}}
	if change != nil {
		change(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy = p
	e.srv = httptest.NewServer(p)
	t.Cleanup(e.srv.Close)
	return e
}

// site registers name with a public address and routes that address to a local server.
func (e *env) site(name, addr string, port int, upstream *httptest.Server) {
	e.dns.answers[name] = [][]string{{addr}}
	e.net.routes[netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port)).String()] = upstream.Listener.Addr().String()
}

// client returns an HTTP client that uses the proxy and never follows redirects.
func (e *env) client(tlsConf *tls.Config) *http.Client {
	u, _ := url.Parse(e.srv.URL)
	return &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: tlsConf, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

func (e *env) get(rawURL string) (*http.Response, string) {
	e.t.Helper()
	resp, err := e.client(nil).Get(rawURL)
	if err != nil {
		e.t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// connect sends a raw CONNECT line and returns the status line and the refusal code.
func (e *env) connect(target string) (int, string) {
	e.t.Helper()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		e.t.Fatalf("CONNECT %s: %v", target, err)
	}
	return resp.StatusCode, resp.Header.Get(RefusedHeader)
}

func TestProxyPlainHTTP(t *testing.T) {
	var seen http.Header
	var seenURL string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, seenURL = r.Header.Clone(), r.URL.String()
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Keep-Alive", "timeout=5")
		_, _ = io.WriteString(w, "hello from "+r.Host)
	}))
	defer up.Close()
	e := newEnv(t, nil)
	e.site("docs.example.com", "93.184.216.34", 80, up)

	req, _ := http.NewRequest(http.MethodGet, "http://Docs.Example.com/guide?page=2", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	req.Header.Set("Accept", "text/html")
	resp, err := e.client(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from docs.example.com" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if seenURL != "/guide?page=2" || seen.Get("Accept") != "text/html" {
		t.Errorf("upstream saw URL %q, Accept %q", seenURL, seen.Get("Accept"))
	}
	// SECURITY: hop-by-hop and proxy headers stop at the proxy, in both directions.
	if seen.Get("Proxy-Authorization") != "" || resp.Header.Get("Keep-Alive") != "" {
		t.Errorf("hop headers leaked: upstream %q, client %q", seen.Get("Proxy-Authorization"), resp.Header.Get("Keep-Alive"))
	}
	if d := e.net.dialed(); len(d) != 1 || d[0] != "93.184.216.34:80" {
		t.Errorf("dials = %v, want exactly the judged address", d)
	}
	// SECURITY: the log names the host and the outcome, never the path or the query (CWE-532).
	logs := e.logText()
	if !strings.Contains(logs, "host=docs.example.com") || !strings.Contains(logs, "outcome=status:200") {
		t.Errorf("log misses host or outcome: %s", logs)
	}
	if strings.Contains(logs, "guide") || strings.Contains(logs, "page=2") || strings.Contains(logs, "c2VjcmV0") {
		t.Errorf("log leaks the URL or a header: %s", logs)
	}
}

func TestProxyConnectTunnel(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secure hello")
	}))
	defer up.Close()
	e := newEnv(t, nil)
	e.site("example.com", "93.184.216.34", 443, up) // httptest's certificate names example.com
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	resp, err := e.client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}).Get("https://example.com/secret/path?token=abc")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "secure hello" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if d := e.net.dialed(); len(d) != 1 || d[0] != "93.184.216.34:443" {
		t.Errorf("dials = %v", d)
	}
	// The log line is written when the tunnel closes; wait for it.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.logText(), "kind=connect host=example.com outcome=ok") {
		if time.Now().After(deadline) {
			t.Fatalf("no tunnel log line: %s", e.logText())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(e.logText(), "secret") || strings.Contains(e.logText(), "token") {
		t.Errorf("log leaks the URL: %s", e.logText())
	}
}

// TestProxyRefusesPrivateAddresses: a public-looking name that resolves into the volunteer's
// network, the host or a metadata service is refused, and no connection is opened.
func TestProxyRefusesPrivateAddresses(t *testing.T) {
	e := newEnv(t, nil)
	private := []string{"10.0.0.5", "172.17.0.1", "192.168.1.1", "192.168.65.254", "127.0.0.1", "0.0.0.0",
		"169.254.169.254", "100.64.0.1", "100.100.100.200", "168.63.129.16", "224.0.0.251", "240.0.0.1",
		"::1", "fe80::1", "fd00::1", "fd00:ec2::254", "::ffff:192.168.1.1", "64:ff9b::a00:1", "2002:c0a8:101::1"}
	for i, addr := range private {
		name := fmt.Sprintf("rebind%d.attacker.example.com", i)
		e.dns.answers[name] = [][]string{{addr}}
		resp, _ := e.get("http://" + name + "/")
		if resp.StatusCode != 403 || resp.Header.Get(RefusedHeader) != CodePrivate {
			t.Errorf("GET to a name at %s: status %d code %q", addr, resp.StatusCode, resp.Header.Get(RefusedHeader))
		}
		status, code := e.connect(name + ":443")
		if status != 403 || code != CodePrivate {
			t.Errorf("CONNECT to a name at %s: status %d code %q", addr, status, code)
		}
	}
	// SECURITY: one private answer among public ones refuses the whole name.
	e.dns.answers["mixed.attacker.example.com"] = [][]string{{"93.184.216.34", "192.168.1.1"}}
	if resp, _ := e.get("http://mixed.attacker.example.com/"); resp.Header.Get(RefusedHeader) != CodePrivate {
		t.Errorf("mixed answers: code %q", resp.Header.Get(RefusedHeader))
	}
	if d := e.net.dialed(); len(d) != 0 {
		t.Errorf("a refused request opened connections: %v", d)
	}
}

// TestProxyPinsResolvedAddress: the name answers with a public address first and a private one
// on every later lookup (DNS rebinding). The proxy must look the name up once per request and
// connect to the answer it judged.
func TestProxyPinsResolvedAddress(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	e := newEnv(t, nil)
	e.dns.answers["rebind.attacker.example.com"] = [][]string{{"93.184.216.34"}, {"192.168.1.1"}}
	e.net.routes["93.184.216.34:80"] = up.Listener.Addr().String()

	resp, body := e.get("http://rebind.attacker.example.com/")
	if resp.StatusCode != 200 || body != "ok" {
		t.Fatalf("first request: status %d body %q", resp.StatusCode, body)
	}
	if n := e.dns.count("rebind.attacker.example.com"); n != 1 {
		t.Errorf("the name was resolved %d times for one request, want 1", n)
	}
	if d := e.net.dialed(); len(d) != 1 || d[0] != "93.184.216.34:80" {
		t.Errorf("dials = %v, want only the judged address", d)
	}
	// The second request gets the private answer and is refused; still no connection to it.
	resp, _ = e.get("http://rebind.attacker.example.com/")
	if resp.Header.Get(RefusedHeader) != CodePrivate {
		t.Errorf("second request: code %q", resp.Header.Get(RefusedHeader))
	}
	for _, d := range e.net.dialed() {
		if strings.HasPrefix(d, "192.168.") {
			t.Errorf("the proxy connected to the rebound address %s", d)
		}
	}
}

func TestProxyRefusesTargets(t *testing.T) {
	e := newEnv(t, nil)
	e.dns.answers["example.com"] = [][]string{{"93.184.216.34"}}
	connects := map[string]string{
		"example.com:22":           CodePort,
		"example.com:80":           CodePort,
		"example.com:8443":         CodePort,
		"example.com:3306":         CodePort,
		"example.com":              CodePort,
		"example.com:":             CodeInvalidTarget,
		"example.com:99999":        CodeInvalidTarget,
		"192.168.1.1:443":          CodeIPLiteral,
		"8.8.8.8:443":              CodeIPLiteral,
		"[::1]:443":                CodeIPLiteral,
		"127.1:443":                CodeIPLiteral,
		"0x7f000001:443":           CodeIPLiteral,
		"localhost:443":            CodeLocalName,
		"host.docker.internal:443": CodeLocalName,
		"nas.local:443":            CodeLocalName,
		"router:443":               CodeLocalName,
	}
	for target, want := range connects {
		if _, code := e.connect(target); code != want {
			t.Errorf("CONNECT %s: code %q, want %q", target, code, want)
		}
	}
	gets := map[string]string{
		"http://example.com:8080/":                               CodePort,
		"http://example.com:443/":                                CodePort,
		"http://192.168.1.1/":                                    CodeIPLiteral,
		"http://127.0.0.1/":                                      CodeIPLiteral,
		"http://[::1]/":                                          CodeIPLiteral,
		"http://2130706433/":                                     CodeIPLiteral,
		"http://localhost/":                                      CodeLocalName,
		"http://host.docker.internal/":                           CodeLocalName,
		"http://nowhere.example.com/":                            CodeResolve,
		"http://example.com/" + strings.Repeat("a", maxURLBytes): CodeURLTooLong,
	}
	for rawURL, want := range gets {
		resp, _ := e.get(rawURL)
		if got := resp.Header.Get(RefusedHeader); got != want {
			t.Errorf("GET %.60s: code %q (status %d), want %q", rawURL, got, resp.StatusCode, want)
		}
	}
	// Userinfo in a proxy-form URL (a Go client would strip it, so the handler is called directly).
	rec := httptest.NewRecorder()
	direct := httptest.NewRequest(http.MethodGet, "http://user:pw@example.com/", nil)
	direct.RemoteAddr = "127.0.0.1:40000"
	e.proxy.ServeHTTP(rec, direct)
	if rec.Code != 400 || rec.Header().Get(RefusedHeader) != CodeInvalidTarget {
		t.Errorf("userinfo: status %d code %q", rec.Code, rec.Header().Get(RefusedHeader))
	}
	// Methods and bodies: reading only.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, _ := http.NewRequest(method, "http://example.com/", strings.NewReader("project file contents"))
		resp, err := e.client(nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 405 || resp.Header.Get(RefusedHeader) != CodeMethod {
			t.Errorf("%s: status %d code %q", method, resp.StatusCode, resp.Header.Get(RefusedHeader))
		}
	}
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", strings.NewReader("project file contents"))
	resp, err := e.client(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(RefusedHeader) != CodeBody {
		t.Errorf("GET with a body: code %q", resp.Header.Get(RefusedHeader))
	}
	if d := e.net.dialed(); len(d) != 0 {
		t.Errorf("refused requests opened connections: %v", d)
	}
	// SECURITY: a refused name never reaches the log (CWE-117); the code does.
	if logs := e.logText(); strings.Contains(logs, "192.168.1.1") || !strings.Contains(logs, "refused:"+CodeIPLiteral) {
		t.Errorf("log of refusals: %s", logs)
	}
}

func TestProxyModes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	allow, _ := ParseHostList("docs.python.org")
	block, _ := ParseHostList(".blocked.example.com")
	e := newEnv(t, func(c *Config) { c.Policy = Policy{Mode: ModeDocs, Allow: allow, Block: block} })
	e.site("docs.python.org", "93.184.216.34", 80, up)
	e.site("news.example.com", "93.184.216.35", 80, up)
	if resp, body := e.get("http://docs.python.org/3/"); resp.StatusCode != 200 || body != "ok" {
		t.Errorf("listed host: status %d", resp.StatusCode)
	}
	if resp, _ := e.get("http://news.example.com/"); resp.Header.Get(RefusedHeader) != CodeHostNotListed {
		t.Errorf("unlisted host in mode docs: code %q", resp.Header.Get(RefusedHeader))
	}
	if _, code := e.connect("news.example.com:443"); code != CodeHostNotListed {
		t.Errorf("unlisted CONNECT in mode docs: code %q", code)
	}
	// SECURITY: a host refused by the mode is not even resolved (no DNS query leaves for it).
	if n := e.dns.count("news.example.com"); n != 0 {
		t.Errorf("an unlisted host was resolved %d times", n)
	}
	open := newEnv(t, func(c *Config) { c.Policy = Policy{Mode: ModeOpen, Block: block} })
	open.site("news.example.com", "93.184.216.35", 80, up)
	if resp, _ := open.get("http://news.example.com/"); resp.StatusCode != 200 {
		t.Errorf("mode open: status %d", resp.StatusCode)
	}
	if resp, _ := open.get("http://x.blocked.example.com/"); resp.Header.Get(RefusedHeader) != CodeHostBlocked {
		t.Errorf("blocked host: code %q", resp.Header.Get(RefusedHeader))
	}
	// New refuses a configuration that would allow nothing or everything by accident.
	if _, err := New(Config{}); err == nil {
		t.Error("New accepted an empty mode")
	}
	if _, err := New(Config{Policy: Policy{Mode: ModeDocs}}); err == nil {
		t.Error("New accepted mode docs with an empty allow-list")
	}
	if _, err := New(Config{Policy: Policy{Mode: ModeOpen}, MaxConns: -1}); err == nil {
		t.Error("New accepted a negative limit")
	}
}

func TestProxyRedirectIsNotFollowed(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://192.168.1.1/admin", http.StatusFound)
	}))
	defer up.Close()
	e := newEnv(t, nil)
	e.site("redirect.example.com", "93.184.216.34", 80, up)
	resp, _ := e.get("http://redirect.example.com/")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "http://192.168.1.1/admin" {
		t.Fatalf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if d := e.net.dialed(); len(d) != 1 {
		t.Errorf("the proxy followed the redirect: %v", d)
	}
}

func TestProxyLimits(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 4096))
	}))
	defer up.Close()

	// Requests per minute.
	e := newEnv(t, func(c *Config) { c.RatePerMinute = 3 })
	e.site("example.com", "93.184.216.34", 80, up)
	for i := 0; i < 3; i++ {
		if resp, _ := e.get("http://example.com/"); resp.StatusCode != 200 {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	if resp, _ := e.get("http://example.com/"); resp.StatusCode != 429 || resp.Header.Get(RefusedHeader) != CodeRate {
		t.Errorf("4th request in a minute: status %d code %q", resp.StatusCode, resp.Header.Get(RefusedHeader))
	}
	e.advance(61 * time.Second)
	if resp, _ := e.get("http://example.com/"); resp.StatusCode != 200 {
		t.Errorf("after the minute: status %d", resp.StatusCode)
	}

	// Bytes per day: the transfer that crosses the limit is cut, later requests are refused.
	b := newEnv(t, func(c *Config) { c.MaxBytesPerDay = 6000 })
	b.site("example.com", "93.184.216.34", 80, up)
	if resp, body := b.get("http://example.com/"); resp.StatusCode != 200 || len(body) != 4096 {
		t.Fatalf("first transfer: status %d, %d bytes", resp.StatusCode, len(body))
	}
	resp, err := b.client(nil).Get("http://example.com/")
	if err == nil {
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil && len(body) == 4096 {
			t.Errorf("the transfer over the day's budget was delivered in full")
		}
	}
	if resp, _ := b.get("http://example.com/"); resp.StatusCode != 429 || resp.Header.Get(RefusedHeader) != CodeBudget {
		t.Errorf("after the budget: status %d code %q", resp.StatusCode, resp.Header.Get(RefusedHeader))
	}
	b.advance(24 * time.Hour)
	if resp, _ := b.get("http://example.com/"); resp.StatusCode != 200 {
		t.Errorf("next day: status %d", resp.StatusCode)
	}

	// Connections at once.
	hold := make(chan struct{})
	started := make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-hold
	}))
	defer slow.Close()
	c := newEnv(t, func(c *Config) { c.MaxConns = 1 })
	c.site("slow.example.com", "93.184.216.34", 80, slow)
	c.site("example.com", "93.184.216.35", 80, up)
	done := make(chan struct{})
	go func() {
		if resp, err := c.client(nil).Get("http://slow.example.com/"); err == nil {
			resp.Body.Close()
		}
		close(done)
	}()
	<-started
	if resp, _ := c.get("http://example.com/"); resp.StatusCode != 503 || resp.Header.Get(RefusedHeader) != CodeBusy {
		t.Errorf("second connection: status %d code %q", resp.StatusCode, resp.Header.Get(RefusedHeader))
	}
	close(hold)
	<-done
}

// TestProxyNotLending (DSV-72): while the limits file says no, nothing is looked up or connected; the next answer counts at once.
func TestProxyNotLending(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer up.Close()
	why := "paused"
	e := newEnv(t, func(c *Config) { c.NotLending = func() string { return why } })
	e.site("example.com", "93.184.216.34", 80, up)
	if resp, _ := e.get("http://example.com/"); resp.StatusCode != 503 || resp.Header.Get(RefusedHeader) != CodeNotLending {
		t.Errorf("paused: status %d code %q", resp.StatusCode, resp.Header.Get(RefusedHeader))
	}
	if code, ref := e.connect("example.com:443"); code != 503 {
		t.Errorf("paused tunnel: status %d code %q", code, ref)
	}
	if n := len(e.net.dialed()); n != 0 {
		t.Errorf("%d connections while paused", n)
	}
	why = ""
	if resp, _ := e.get("http://example.com/"); resp.StatusCode != 200 {
		t.Errorf("after the pause: status %d", resp.StatusCode)
	}
}

func TestProxyClientAndHealth(t *testing.T) {
	e := newEnv(t, nil)
	e.dns.answers["example.com"] = [][]string{{"93.184.216.34"}}
	// SECURITY: a client from a public address is refused: no open proxy for the internet.
	for _, remote := range []string{"203.0.114.7:50000", "8.8.8.8:1234", "[2606:4700::1]:1234", "not-an-address"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = remote
		e.proxy.ServeHTTP(rec, req)
		if rec.Code != 403 || rec.Header().Get(RefusedHeader) != CodeClient {
			t.Errorf("client %s: status %d code %q", remote, rec.Code, rec.Header().Get(RefusedHeader))
		}
	}
	for _, remote := range []string{"172.20.0.3:40000", "10.1.2.3:40000", "127.0.0.1:40000", "[fd00::5]:40000"} {
		if !clientAllowed(remote) {
			t.Errorf("client %s should be allowed", remote)
		}
	}
	resp, err := http.Get(e.srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok\n" {
		t.Errorf("healthz: status %d body %q", resp.StatusCode, body)
	}
	// Anything else that is not a proxy request is refused, not served.
	resp, err = http.Get(e.srv.URL + "/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || resp.Header.Get(RefusedHeader) != CodeInvalidTarget {
		t.Errorf("origin-form request: status %d", resp.StatusCode)
	}
}

// TestPublicControl: the dialer's last check, on its own.
func TestPublicControl(t *testing.T) {
	for addr, want := range map[string]string{
		"93.184.216.34:443":          "",
		"93.184.216.34:80":           "",
		"[2606:4700:4700::1111]:443": "",
		"127.0.0.1:80":               CodePrivate,
		"10.0.0.1:443":               CodePrivate,
		"192.168.1.1:80":             CodePrivate,
		"169.254.169.254:80":         CodePrivate,
		"[::1]:443":                  CodePrivate,
		"[fd00::1]:443":              CodePrivate,
		"[::ffff:10.0.0.1]:443":      CodePrivate,
		"93.184.216.34:22":           CodePort,
		"93.184.216.34:8080":         CodePort,
		"example.com:443":            CodeInvalidTarget,
	} {
		err := PublicControl("tcp", addr, nil)
		got := ""
		var ref *Refusal
		if errors.As(err, &ref) {
			got = ref.Code
		}
		if got != want {
			t.Errorf("PublicControl(%s) = %q, want %q", addr, got, want)
		}
	}
	// The real dialer with the hook cannot reach a local listener, whatever asks it to.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p, err := New(Config{Policy: Policy{Mode: ModeOpen}, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := p.cfg.Dial(context.Background(), "tcp", ln.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("the guarded dialer connected to a loopback listener")
	}
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Code != CodePrivate {
		t.Errorf("guarded dialer error = %v, want a private_address refusal", err)
	}
}
