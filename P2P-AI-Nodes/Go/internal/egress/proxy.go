package egress

// proxy.go: the HTTP proxy that applies policy.go (docs/features/egress-proxy.md).
//
// Purpose: carry `CONNECT host:443` tunnels and plain `GET`/`HEAD http://host/` requests of the
// node's web runner to the public internet, and refuse everything else.
//
// Inputs / trust boundaries: every request line and header comes from a job a model steers
// (untrusted). DNS answers are untrusted too: a name the attacker owns can answer with a private
// address, or with a public one first and a private one later (DNS rebinding).
// Outputs: the tunnel or the upstream's response; or a refusal with a fixed code in the
// `X-Egress-Refused` header. One log line per request: kind, host, port, outcome, bytes, time.
//
// Security controls:
//   - Resolve once, judge every answer, connect to exactly a judged address. The name is never
//     resolved a second time, so rebinding has nothing to change (CWE-918, CWE-367, NIST SC-7).
//   - One answer that is not public refuses the whole name: no mixing of public and private.
//   - The dialer's Control hook judges the address again right before connect(2), so a mistake
//     in the code above still cannot reach a private address (defence in depth).
//   - Ports: 443 for CONNECT, 80 for plain HTTP. Nothing else (no SSH, SMTP, databases; CM-7).
//   - Plain HTTP: GET and HEAD only, no request body, URL of at most 2048 bytes, redirects are
//     passed back and not followed (each new host is a new, judged request).
//   - The volunteer's limits: requests per minute, bytes per day, connections at once, seconds
//     per connection (CWE-400, CWE-770, NIST SC-5).
//   - Clients must come from a private or loopback address: a listener published to the internet
//     by mistake is not an open proxy.
//   - Logs hold the host, never the path, query or headers (CWE-532), and only a host that passed
//     the name grammar (CWE-117 log injection).
//
// Known limit, by design: inside a CONNECT tunnel the proxy sees ciphertext. It cannot see the
// URL, the method or a request body there. See the feature page, section 6.
//
// Dependencies: Go standard library only (net/http, net/netip).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	portHTTPS      = 443
	portHTTP       = 80
	maxURLBytes    = 2048             // design rule: a URL is not a channel for file contents
	maxDialAddrs   = 4                // addresses of one name that are tried in turn
	resolveTimeout = 5 * time.Second  // one DNS lookup
	dialTimeout    = 10 * time.Second // one TCP connect
	headerTimeout  = 20 * time.Second // upstream response headers (plain HTTP)
	// RefusedHeader carries the refusal code to the client (the web runner maps it to a tool error).
	RefusedHeader = "X-Egress-Refused"
)

// Resolver is the DNS lookup the proxy uses; *net.Resolver satisfies it. Tests replace it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc opens the TCP connection to an address the proxy already judged. Tests replace it.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Config is everything the proxy needs. Zero limits take the defaults of New.
type Config struct {
	Policy         Policy
	RatePerMinute  int           // new requests and tunnels per minute; default 60
	MaxBytesPerDay int64         // bytes in both directions per UTC day; default 500 MiB
	MaxConns       int           // requests and tunnels at the same time; default 32
	MaxConnTime    time.Duration // life of one request or tunnel; default 120 s
	Resolver       Resolver      // default: the Go resolver
	Dial           DialFunc      // default: a dialer guarded by PublicControl
	Logf           func(format string, args ...any)
	Now            func() time.Time
	// NotLending, when set, says why this computer reads no websites for others now, or "" (DSV-72).
	NotLending func() string
}

// Proxy is an http.Handler. Create it with New.
type Proxy struct {
	cfg       Config
	transport *http.Transport
	sem       chan struct{}

	mu          sync.Mutex
	windowStart time.Time
	windowCount int
	day         string
	dayBytes    int64
}

// PublicControl is a net.Dialer Control hook: it refuses, right before connect(2), an address
// that is not public or a port other than 80 and 443.
//
// Security: this runs on the resolved address, after any name handling, so it holds even if the
// code that picked the address is wrong (CWE-918; NIST SC-7).
func PublicControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return refuse(CodeInvalidTarget, 400)
	}
	if !IsPublic(ap.Addr()) {
		return refuse(CodePrivate, 403)
	}
	if ap.Port() != portHTTP && ap.Port() != portHTTPS {
		return refuse(CodePort, 403)
	}
	return nil
}

// New checks the configuration and returns the proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.Policy.Mode != ModeDocs && cfg.Policy.Mode != ModeOpen {
		return nil, errors.New("egress: mode must be docs or open")
	}
	if cfg.Policy.Mode == ModeDocs && cfg.Policy.Allow.Len() == 0 {
		return nil, errors.New("egress: mode docs needs a non-empty allow-list")
	}
	if cfg.RatePerMinute == 0 {
		cfg.RatePerMinute = 60
	}
	if cfg.MaxBytesPerDay == 0 {
		cfg.MaxBytesPerDay = 500 << 20
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 32
	}
	if cfg.MaxConnTime == 0 {
		cfg.MaxConnTime = 120 * time.Second
	}
	if cfg.RatePerMinute < 0 || cfg.MaxBytesPerDay < 0 || cfg.MaxConns < 0 || cfg.MaxConnTime < 0 {
		return nil, errors.New("egress: limits must be positive")
	}
	if cfg.Resolver == nil {
		// PreferGo: the same resolver on every platform, no C library behaviour to reason about.
		cfg.Resolver = &net.Resolver{PreferGo: true}
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: dialTimeout, Control: PublicControl}
		cfg.Dial = d.DialContext
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	p := &Proxy{cfg: cfg, sem: make(chan struct{}, cfg.MaxConns)}
	p.transport = &http.Transport{
		// SECURITY: never the environment's proxy settings; this process is the last hop.
		Proxy: nil,
		// Every upstream connection goes through dial(), which resolves, judges and pins.
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || port != strconv.Itoa(portHTTP) {
				return nil, refuse(CodePort, 403)
			}
			conn, ref := p.dial(ctx, host, portHTTP)
			if ref != nil {
				return nil, ref
			}
			return conn, nil
		},
		// One connection per request: each request is resolved and judged on its own.
		DisableKeepAlives:      true,
		DisableCompression:     true, // pass the upstream's bytes through unchanged
		ResponseHeaderTimeout:  headerTimeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return p, nil
}

// admit applies the volunteer's limits to a new request and takes a connection slot.
// The caller must call release() when admit returned nil.
func (p *Proxy) admit() *Refusal {
	// SECURITY: the person's pause comes first and costs no name lookup and no connection (NIST AC-3).
	if p.cfg.NotLending != nil && p.cfg.NotLending() != "" {
		return refuse(CodeNotLending, 503)
	}
	now := p.cfg.Now()
	p.mu.Lock()
	p.rollDay(now)
	if p.dayBytes >= p.cfg.MaxBytesPerDay {
		p.mu.Unlock()
		return refuse(CodeBudget, 429)
	}
	if now.Sub(p.windowStart) >= time.Minute {
		p.windowStart, p.windowCount = now, 0
	}
	if p.windowCount >= p.cfg.RatePerMinute {
		p.mu.Unlock()
		return refuse(CodeRate, 429)
	}
	p.windowCount++
	p.mu.Unlock()
	select {
	case p.sem <- struct{}{}:
		return nil
	default:
		return refuse(CodeBusy, 503)
	}
}

func (p *Proxy) release() { <-p.sem }

// rollDay starts a new byte count when the UTC day changed. Caller holds p.mu.
func (p *Proxy) rollDay(now time.Time) {
	if d := now.UTC().Format("2006-01-02"); d != p.day {
		p.day, p.dayBytes = d, 0
	}
}

// spend books n transferred bytes. It returns false when the day's budget is used up; the
// caller then stops copying.
func (p *Proxy) spend(n int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rollDay(p.cfg.Now())
	p.dayBytes += n
	return p.dayBytes <= p.cfg.MaxBytesPerDay
}

// dial resolves host, judges every answer and connects to one of the judged addresses.
//
// Security: the heart of the proxy. (1) Every answer must be public, or the name is refused: an
// attacker's name that answers "public and 192.168.1.1" gets nothing. (2) The connection goes to
// the address literal that was judged, never to the name, so a second DNS answer cannot differ
// from the first (DNS rebinding, CWE-367). (3) The default dialer judges the address once more.
func (p *Proxy) dial(ctx context.Context, host string, port int) (net.Conn, *Refusal) {
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	addrs, err := p.cfg.Resolver.LookupNetIP(rctx, "ip", host)
	cancel()
	if err != nil || len(addrs) == 0 {
		return nil, refuse(CodeResolve, 502)
	}
	for _, a := range addrs {
		if !IsPublic(a) {
			return nil, refuse(CodePrivate, 403)
		}
	}
	if len(addrs) > maxDialAddrs {
		addrs = addrs[:maxDialAddrs]
	}
	for _, a := range addrs {
		conn, err := p.cfg.Dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), uint16(port)).String())
		if err == nil {
			return conn, nil
		}
		var ref *Refusal
		if errors.As(err, &ref) {
			return nil, ref // the Control hook refused: do not try further addresses
		}
	}
	return nil, refuse(CodeConnect, 502)
}

// target splits "host:port" (or "host" when defPort > 0) and checks name and port.
func target(hostport string, defPort, wantPort int) (string, *Refusal) {
	host, portText := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		return "", refuse(CodeIPLiteral, 403)
	}
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host, portText = hostport[:i], hostport[i+1:]
	}
	port := defPort
	if portText != "" {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 1 || n > 65535 || len(portText) > 5 {
			return "", refuse(CodeInvalidTarget, 400)
		}
		port = n
	} else if strings.HasSuffix(hostport, ":") {
		return "", refuse(CodeInvalidTarget, 400)
	}
	h, ref := NormalizeHost(host)
	if ref != nil {
		return "", ref
	}
	if port != wantPort {
		return "", refuse(CodePort, 403) // SECURITY: 443 for tunnels, 80 for plain HTTP, nothing else
	}
	return h, nil
}

// clientAllowed reports whether the peer is on a private or loopback address, which is where the
// web runner lives (the internal Docker network).
func clientAllowed(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsLoopback() || a.IsPrivate()
}

// ServeHTTP routes a request: CONNECT, a proxy-form GET/HEAD, or the health check.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := p.cfg.Now()
	// SECURITY: not an open proxy for the internet, even when the port is published by mistake.
	if !clientAllowed(r.RemoteAddr) {
		p.deny(w, "-", "-", refuse(CodeClient, 403), start)
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		p.serveConnect(w, r, start)
	case r.URL.IsAbs():
		p.serveHTTP(w, r, start)
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	default:
		p.deny(w, "-", "-", refuse(CodeInvalidTarget, 400), start)
	}
}

// deny answers a refusal and logs it. host must be "-" or a name that passed NormalizeHost.
func (p *Proxy) deny(w http.ResponseWriter, kind, host string, ref *Refusal, start time.Time) {
	w.Header().Set(RefusedHeader, ref.Code)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(ref.Status)
	_, _ = io.WriteString(w, "egress proxy refused this request: "+ref.Code+"\n")
	p.logLine(kind, host, "refused:"+ref.Code, 0, 0, start)
}

// logLine writes the one line the volunteer reads. SECURITY: host only; no path, query, header
// or body ever reaches the log (CWE-532), and host is a validated name or "-" (CWE-117).
func (p *Proxy) logLine(kind, host, outcome string, up, down int64, start time.Time) {
	p.cfg.Logf("egress kind=%s host=%s outcome=%s bytes_up=%d bytes_down=%d ms=%d",
		kind, host, outcome, up, down, p.cfg.Now().Sub(start).Milliseconds())
}

// serveConnect opens a tunnel to host:443.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request, start time.Time) {
	host, ref := target(r.Host, 0, portHTTPS)
	if ref != nil {
		p.deny(w, "connect", "-", ref, start)
		return
	}
	if ref := p.cfg.Policy.CheckHost(host); ref != nil {
		p.deny(w, "connect", host, ref, start)
		return
	}
	if ref := p.admit(); ref != nil {
		p.deny(w, "connect", host, ref, start)
		return
	}
	defer p.release()
	up, ref := p.dial(r.Context(), host, portHTTPS)
	if ref != nil {
		p.deny(w, "connect", host, ref, start)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		p.deny(w, "connect", host, refuse(CodeConnect, 502), start)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		p.logLine("connect", host, "failed:hijack", 0, 0, start)
		return
	}
	defer client.Close()
	// SECURITY: a tunnel cannot stay open for ever (CWE-400); both ends get the same deadline.
	deadline := time.Now().Add(p.cfg.MaxConnTime)
	_ = client.SetDeadline(deadline)
	_ = up.SetDeadline(deadline)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		p.logLine("connect", host, "failed:client", 0, 0, start)
		return
	}
	var sent int64
	done := make(chan struct{})
	go func() {
		// rw.Reader may already hold bytes the client sent right after its CONNECT line.
		sent = p.pipe(up, rw.Reader)
		// Client finished or budget used up: closing both ends stops the other direction too.
		_ = up.Close()
		_ = client.Close()
		close(done)
	}()
	received := p.pipe(client, up)
	_ = up.Close()
	_ = client.Close()
	<-done
	p.logLine("connect", host, "ok", sent, received, start)
}

// pipe copies src to dst and books every chunk against the day's budget.
func (p *Proxy) pipe(dst io.Writer, src io.Reader) int64 {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if !p.spend(int64(n)) {
				return total // SECURITY: the volunteer's daily volume limit ends the transfer
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total
			}
			total += int64(n)
		}
		if err != nil {
			return total
		}
	}
}

// Headers that describe one hop and must not travel on (RFC 9110 section 7.6.1), plus the
// proxy's own.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func copyHeaders(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopHeaders {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for k, vs := range src {
		if drop[k] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// serveHTTP forwards one plain-HTTP GET or HEAD to host:80.
func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request, start time.Time) {
	// SECURITY: reading only. A body or another method could carry project data out (the design's
	// exfiltration rule); inside TLS this cannot be seen, here it can, so it is enforced.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		p.deny(w, "http", "-", refuse(CodeMethod, 405), start)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		p.deny(w, "http", "-", refuse(CodeBody, 400), start)
		return
	}
	if r.URL.Scheme != "http" || r.URL.User != nil || r.URL.Opaque != "" {
		p.deny(w, "http", "-", refuse(CodeInvalidTarget, 400), start)
		return
	}
	if len(r.URL.String()) > maxURLBytes {
		p.deny(w, "http", "-", refuse(CodeURLTooLong, 414), start)
		return
	}
	host, ref := target(r.URL.Host, portHTTP, portHTTP)
	if ref != nil {
		p.deny(w, "http", "-", ref, start)
		return
	}
	if ref := p.cfg.Policy.CheckHost(host); ref != nil {
		p.deny(w, "http", host, ref, start)
		return
	}
	if ref := p.admit(); ref != nil {
		p.deny(w, "http", host, ref, start)
		return
	}
	defer p.release()
	ctx, cancel := context.WithTimeout(r.Context(), p.cfg.MaxConnTime)
	defer cancel()
	u := *r.URL
	u.Host, u.Fragment = host, "" // the normalized name; the port is always 80
	out, err := http.NewRequestWithContext(ctx, r.Method, u.String(), nil)
	if err != nil {
		p.deny(w, "http", host, refuse(CodeInvalidTarget, 400), start)
		return
	}
	copyHeaders(out.Header, r.Header)
	// RoundTrip, not Client.Do: a redirect is answered to the client, never followed here.
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		var ref *Refusal
		if !errors.As(err, &ref) {
			ref = refuse(CodeConnect, 502)
		}
		p.deny(w, "http", host, ref, start)
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	received := p.pipe(w, resp.Body)
	p.logLine("http", host, fmt.Sprintf("status:%d", resp.StatusCode), 0, received, start)
}
