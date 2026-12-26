package node

// HTTP client with optional mTLS / SHA-256 certificate pin; size-capped responses (CWE-770); NDJSON streaming. Redirects are disabled to prevent credential and prompt forwarding.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

const maxResponse = 64 << 20

// backendDialTimeout bounds the TCP connect to the provider Ollama (newClient with an address policy).
// A variable so tests can shorten it.
var backendDialTimeout = 5 * time.Second

type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("http %d", e.Status) }

type Client struct {
	base string
	hc   *http.Client
	// breaker, set on the provider-Ollama clients only (backend_breaker.go), makes every request fail at once while
	// the backend is unreachable.
	breaker *backendBreaker
	// trust says how this client checks the gateway's certificate (CA file, pins, pin-only), so a refused
	// handshake can be logged with its reason (tls_reject_log.go). Zero value for plain-http clients.
	trust tlsTrust
	// kex holds the key exchange word (a string) of the newest TLS connection; gateway clients only (key_exchange.go).
	kex atomic.Value
}

func NewClient(base string, t TLSConfig, timeout time.Duration) (*Client, error) {
	return newClient(base, t, timeout, nil)
}

// ParseGatewayProxy checks a gateway_proxy value: http://host:port with nothing else (NODE-SPEC section 10).
//
// Security: no user name or password (they would travel in clear to the relay and land in its logs, CWE-522),
// no path, query or fragment, a port from 1 to 65535. Plain http is right here: the relay sits on the stack's
// internal network and carries only the node's TLS tunnel, never readable traffic (CWE-319).
func ParseGatewayProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return nil, errors.New("gateway_proxy must be http://host:port")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("gateway_proxy must be http://host:port with a port from 1 to 65535")
	}
	return &url.URL{Scheme: "http", Host: u.Host}, nil
}

// NewGatewayClient is NewClient for the gateway connection: with proxy set, every connection goes as a
// CONNECT tunnel through that relay (the all-in-one stack's remote mode). Empty proxy = a direct connection.
func NewGatewayClient(base string, t TLSConfig, timeout time.Duration, proxy string) (*Client, error) {
	return NewGatewayClientReach(base, t, timeout, proxy, ReachConfig{})
}

// NewGatewayClientReach is NewGatewayClient with the node's own reach dialer (ADR-026 phase 6, reach_client.go):
// with r active, every gateway connection goes through the in-process relay / punch dialer to base's relay name, and
// the node's TLS (CA or pin, mTLS) runs end to end inside it. r and proxy are exclusive (validateReach).
// Security: the dialer only ever reaches the one gateway id in base (reach.Dialer.DialContext refuses anything that
// is not a relay name, CWE-441); no environment proxy (CWE-441). Inside a relay or punched path the node's TLS is a
// device-to-device session: TLS 1.3 with the post-quantum hybrid first (SHP-N3, reach.SessionTLS); on every path its
// key exchange is remembered, and refused with r.RequirePostQuantum (key_exchange.go, CWE-757).
func NewGatewayClientReach(base string, t TLSConfig, timeout time.Duration, proxy string, r ReachConfig) (*Client, error) {
	c, err := newClient(base, t, timeout, nil)
	if err != nil {
		return c, err
	}
	if tlsCfg := c.hc.Transport.(*http.Transport).TLSClientConfig; tlsCfg != nil {
		if r.Active() {
			reach.SessionTLS(tlsCfg)
		}
		c.watchKeyExchange(tlsCfg, r.RequirePostQuantum)
	} else if r.RequirePostQuantum {
		return nil, errors.New("reach.require_post_quantum needs an https gateway URL")
	}
	if r.Active() {
		if proxy != "" {
			return nil, errors.New("reach and gateway_proxy cannot both carry the gateway connection")
		}
		if _, _, ok := reachTarget(base); !ok {
			return nil, errors.New("reach needs an https relay-name gateway URL")
		}
		d, err := reachDialer(r, nil)
		if err != nil {
			return nil, err
		}
		c.hc.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, addr)
		}
		return c, nil
	}
	if proxy == "" {
		if r.publicGateway {
			// SECURITY: like the probe before it, every connection to a discovered gateway goes to a public address,
			// judged after the name lookup (CWE-918, CWE-367).
			d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
				Control: netguard.Control(func(ap netip.AddrPort) bool { return netguard.IsPublic(ap.Addr()) })}
			c.hc.Transport.(*http.Transport).DialContext = d.DialContext
		}
		return c, nil
	}
	u, err := ParseGatewayProxy(proxy)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(base, "https://") {
		return nil, errors.New("gateway_proxy needs an https gateway URL")
	}
	// SECURITY: only this fixed relay, never the environment's HTTP(S)_PROXY settings (CWE-441).
	c.hc.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	return c, nil
}

// GatewayHTTPClient returns an HTTP client that trusts the gateway at base by the node's own TLS rules (CA file, pinned
// certificate), for other programs of this module that talk to the same gateway (p2pbench). It follows no redirect and
// uses no proxy. Errors: a bad URL, a TLS setting without https, an unreadable CA file, a malformed pin.
//
// SECURITY: the same checks as the node itself (validateTLSConfig, CWE-295); there is no way to switch them off.
func GatewayHTTPClient(base string, t TLSConfig, timeout time.Duration) (*http.Client, error) {
	c, err := newClient(base, t, timeout, nil)
	if err != nil {
		return nil, err
	}
	return c.hc, nil
}

// newClient builds the client; control, when non-nil, is installed as the dialer's Control hook so every
// resolved address is checked right before connect (NODE-SPEC 10.1 ollama_url policy, CWE-918).
func newClient(base string, t TLSConfig, timeout time.Duration, control func(string, string, syscall.RawConn) error) (*Client, error) {
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, errors.New("endpoint URL must use http or https")
	}
	if err := validateTLSConfig(base, t); err != nil {
		return nil, err
	}
	tr := &http.Transport{}
	if control != nil {
		// SECURITY: no proxy (Transport.Proxy stays nil) and a policy-checked dialer for the provider Ollama.
		// The provider Ollama is local (the same host or Compose network), so a connect that takes seconds means
		// it is gone. A crashed backend container leaves no host to answer, and each job then waited the old
		// 30 s connect timeout before the gateway could fail over (chaos load run 2026-11-14, max 30 s).
		// SECURITY: a bounded wait keeps a dead backend from holding jobs and slots (NIST SC-5, CWE-400).
		d := &net.Dialer{Timeout: backendDialTimeout, KeepAlive: 30 * time.Second, Control: control}
		tr.DialContext = d.DialContext
	}
	if strings.HasPrefix(base, "https://") {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: verification stays on (CWE-295)
		if t.CAFile != "" {
			pem, err := os.ReadFile(t.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("bad ca_file")
			}
			cfg.RootCAs = pool
		}
		if t.ClientCertFile != "" {
			key := t.ClientKeyFile
			if key == "" {
				key = t.ClientCertFile
			}
			cert, err := tls.LoadX509KeyPair(t.ClientCertFile, key)
			if err != nil {
				return nil, err
			}
			cfg.Certificates = []tls.Certificate{cert}
		}
		pins, err := parsePins(t.PinSHA256) // validated above; parsed again for the digests
		if err != nil {
			return nil, err
		}
		if len(pins) > 0 {
			// SECURITY: runs after Go's chain and host-name checks (VerifyPeerCertificate is extra,
			// never instead); the leaf must match one of the pins, current or backup (CWE-295).
			cfg.VerifyPeerCertificate = leafPinCheck(pins)
		}
		if t.PinOnly {
			// SECURITY-WARNING: pin-only (ADR-037 P4) skips the chain and host-name checks, because a volunteer
			// gateway's private CA is unknown to this node. It is safe only because validateTLSConfig made a pin
			// mandatory: VerifyPeerCertificate still runs with InsecureSkipVerify and refuses any leaf whose SHA-256
			// is not pinned, and the pin came from the gateway's Ed25519-signed advert (CWE-295, CWE-345).
			cfg = pinOnlyTLS(pins, cfg.Certificates)
		}
		tr.TLSClientConfig = cfg
	}
	trust := tlsTrust{https: strings.HasPrefix(base, "https://"), caFile: t.CAFile != "", pinned: t.PinSHA256 != "", pinOnly: t.PinOnly}
	return &Client{base: strings.TrimRight(base, "/"), trust: trust, hc: &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// leafPinCheck returns a VerifyPeerCertificate hook that accepts only a leaf whose SHA-256 (DER) is one of pins.
// pins are 64 lowercase hex digests (parsePins). Security: constant-time comparison; no leaf, no pass (CWE-295).
func leafPinCheck(pins []string) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("no certificate")
		}
		s := sha256.Sum256(raw[0])
		got := hex.EncodeToString(s[:])
		for _, pin := range pins {
			if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) == 1 {
				return nil
			}
		}
		return &pinMismatchError{leafSHA: got}
	}
}

// errPinMismatch is the refusal of a served leaf whose SHA-256 is not pinned; tls_reject_log.go reports it.
var errPinMismatch = errors.New("certificate pin mismatch")

// pinMismatchError carries the served leaf's SHA-256 (public, computed from the certificate the server sent) so the
// refusal can be logged with it; errors.Is(err, errPinMismatch) still matches.
type pinMismatchError struct{ leafSHA string }

func (e *pinMismatchError) Error() string        { return errPinMismatch.Error() }
func (e *pinMismatchError) Is(target error) bool { return target == errPinMismatch }

// pinOnlyTLS is the TLS client config of pin-only trust (ADR-037 P4): the served leaf must match one of pins, and no
// chain or host name is checked. pins must not be empty (callers check; an empty list would refuse every server).
// certs are optional client certificates (mTLS) to present.
// Security: TLS 1.2 minimum; the leaf hash is the whole trust decision, so the caller must take pins from an
// authenticated source (the signed advert, or the operator) (CWE-295).
func pinOnlyTLS(pins []string, certs []tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: certs,
		// SECURITY-WARNING: replaced by the pin check below, which Go runs even with this set (see newClient).
		InsecureSkipVerify: true, //nolint:gosec // pinned leaf instead of a chain (ADR-037 P4)
		VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
			if len(pins) == 0 {
				return errors.New("no pin")
			}
			return leafPinCheck(pins)(raw, chains)
		},
	}
}

func (c *Client) do(method, path string, body any, headers map[string]string) (*http.Response, error) {
	return c.doCtx(context.Background(), method, path, body, headers)
}

func (c *Client) doCtx(ctx context.Context, method, path string, body any, headers map[string]string) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.breaker == nil {
		res, err := c.hc.Do(req)
		if err != nil {
			c.trust.logReject(c.base, err) // PC finding 2026-12-12: say why the gateway's certificate was refused
			c.noteKeyExchangeRefusal(err)  // SHP-N3: or its key exchange
		}
		return res, err
	}
	if c.breaker.open() {
		return nil, errBackendDown
	}
	res, err := c.hc.Do(req)
	// A request the caller cancelled says nothing about the backend, and neither does an address the NODE-SPEC 10.1
	// policy refused (a configuration or rebinding problem, reported as itself); any other transport error opens
	// the breaker.
	if err == nil || (ctx.Err() == nil && !errors.Is(err, ErrPolicy)) {
		c.breaker.report(err)
	}
	return res, err
}

// errBadResponse is a backend answer that is unreadable, not JSON or larger than maxResponse.
var errBadResponse = errors.New("bad or oversized response")

// JSON performs a request and decodes a JSON object response.
func (c *Client) JSON(method, path string, body any, headers map[string]string) (map[string]any, error) {
	return c.JSONCtx(context.Background(), method, path, body, headers)
}

// JSONCtx is JSON with a context, so a long request (a heartbeat the gateway holds open) can be cut short.
func (c *Client) JSONCtx(ctx context.Context, method, path string, body any, headers map[string]string) (map[string]any, error) {
	res, err := c.doCtx(ctx, method, path, body, headers)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errors.New("bad or oversized response")
	}
	if res.StatusCode >= 300 {
		return nil, &HTTPError{res.StatusCode}
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Stream calls fn for each NDJSON line until EOF or fn returns false.
func (c *Client) Stream(method, path string, body any, fn func(map[string]any) bool) error {
	return c.stream(context.Background(), method, path, body, fn)
}

// StreamIdle is Stream with an idle limit instead of the client's whole-request timeout: it fails when no line
// arrives for idle. Use it on a client built with timeout 0. A model download can take hours, but a stalled one must
// not hold the node's model lock forever (NODE-SPEC 4.1; CWE-400).
func (c *Client) StreamIdle(method, path string, body any, idle time.Duration, fn func(map[string]any) bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t := time.AfterFunc(idle, cancel) // SECURITY: a silent backend is cut off after idle
	defer t.Stop()
	return c.stream(ctx, method, path, body, func(m map[string]any) bool {
		t.Reset(idle)
		return fn(m)
	})
}

func (c *Client) stream(ctx context.Context, method, path string, body any, fn func(map[string]any) bool) error {
	return c.streamH(ctx, method, path, body, nil, fn)
}

// streamH is stream with request headers (the Nexus proxy's Authorization header, nexus_backend.go).
func (c *Client) streamH(ctx context.Context, method, path string, body any, headers map[string]string, fn func(map[string]any) bool) error {
	return c.streamHdr(ctx, method, path, body, headers, nil, fn)
}

// streamHdr is streamH that also hands the response headers of a successful answer to onHdr (nil: not wanted)
// before the first chunk. SECURITY: onHdr must treat them as untrusted backend input (CWE-20).
func (c *Client) streamHdr(ctx context.Context, method, path string, body any, headers map[string]string, onHdr func(http.Header), fn func(map[string]any) bool) error {
	res, err := c.doCtx(ctx, method, path, body, headers)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return &HTTPError{res.StatusCode}
	}
	if onHdr != nil {
		onHdr(res.Header)
	}
	r := bufio.NewReaderSize(res.Body, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > maxResponse {
			return errors.New("line too large")
		}
		if t := bytes.TrimSpace(line); len(t) > 0 {
			m := map[string]any{}
			if json.Unmarshal(t, &m) != nil {
				return errors.New("bad ndjson")
			}
			if !fn(m) {
				return nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// releaseOnClose runs release once when the response body is closed (a NEXUS Engine slot held for an embed answer).
type releaseOnClose struct {
	io.ReadCloser
	release func()
}

func (r *releaseOnClose) Close() error {
	err := r.ReadCloser.Close()
	r.release()
	return err
}
