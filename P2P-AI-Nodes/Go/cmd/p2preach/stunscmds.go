package main

// stunscmds.go -- P2P-AI-Stuns (ADR-032 M6, phase 4): a public STUN server that registers itself with the master
// registry, so the apps can find it in the master's signed list (docs/features/p2p-ai-stuns.md).
//
//	p2preach stuns [--listen :3478] [--public-host NAME] [--public-port 3478] [--key-file FILE] [--create-key]
//	               [--registry URL] [--interval 300] [--ca FILE] [--allow-http] [--per-source 10] [--global 2000]
//	    Runs the STUN responder (as stun-serve) and, every --interval seconds, signs this server's registration and
//	    posts it to the registry. Every flag also reads a STUNS_* environment variable (the container image's way).
//	p2preach stuns-register --public-host NAME [--public-port 3478] --key-file FILE --registry URL [--ca FILE]
//	               [--allow-http]
//	    Posts one signed registration and prints the registry's answer (for checks and scripts).
//
// The registration is the registry's format (the private master repository, master/registry/src/stuns.ts): Ed25519 over
// "P2PSTUNS-REG-V1\n" + canonical JSON (keys sorted, no spaces), valid 900 s, seq = unix seconds (grows across
// restarts). The registry lists the server only after its own STUN probe of host:port answers.
//
// Inputs / trust boundaries: flags and environment (the operator, trusted); the key file (secret, owner-only); the
// registry's HTTP answer (untrusted: read up to 4 KiB, only its status and a short error code are used).
//
// Security:
//   - The seed is read from a 0600 file and never printed or logged; only the public key is (CWE-532, CWE-798).
//   - The registry URL must be https with no credentials, query or fragment; TLS 1.2+ with verified certificates
//     (system roots, or --ca); plain http only with --allow-http, which is logged as INSECURE — DEV ONLY (CWE-319,
//     NIST SC-8). Redirects are not followed, so the signed body never goes anywhere else (CWE-601).
//   - Inputs are allow-list checked before use (host name or IPv4 as the registry checks it, ports, interval) and
//     the process fails closed on any bad value (CWE-20, NIST CM-6).
//   - The registration says nothing secret: host, port, public key, times. The answer is never echoed raw (log
//     injection, CWE-117): only an error code made of [a-z_] is printed.
//   - When the responder stops, the register loop stops too, so a dead server drops out of the list within 900 s.
//
// Dependencies: Go standard library (crypto/ed25519, net/http, crypto/tls) and internal/reach.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const (
	stunsRegPrefix   = "P2PSTUNS-REG-V1\n"
	stunsRegLifetime = 900 // seconds; the registry's MAX_REG_LIFETIME
	stunsMaxAnswer   = 4096
	// defaultStunsRegistryURL is the master registry a release builds in (ADR-032 M7). Empty until phase 6 (the live
	// domain): with no --registry the server only answers STUN and registers nowhere.
	defaultStunsRegistryURL = ""
)

// stunsHostRE is the registry's host rule: lower-case RFC 1123 labels (an IPv4 literal also matches it).
var stunsHostRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// errCodeRE allows only the registry's machine error codes into the output (CWE-117).
var errCodeRE = regexp.MustCompile(`^[a-z_]{1,32}$`)

// validStunsHost reports whether h is a public name or IPv4 literal the registry accepts. All-digit-and-dot names
// must be a real IPv4 address; IPv6 literals are refused (as the registry does).
func validStunsHost(h string) bool {
	if len(h) < 1 || len(h) > 253 || !stunsHostRE.MatchString(h) {
		return false
	}
	if strings.Trim(h, "0123456789.") == "" {
		a, err := netip.ParseAddr(h)
		return err == nil && a.Is4()
	}
	return true
}

// stunsRegistration is the signed part of a registration; field names are the registry's.
type stunsRegistration struct {
	Host      string
	Port      int
	PublicKey string
	Seq       int64
	IssuedAt  int64
	ExpiresAt int64
}

// canonical returns the registry's canonical JSON of r (keys byte-sorted, no spaces). host is checked by
// validStunsHost and the base64 alphabet needs no escaping, so json.Marshal of the two strings is exact.
func (r stunsRegistration) canonical() string {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	return fmt.Sprintf(`{"expires_at":%d,"host":%s,"issued_at":%d,"kind":"stuns_register","port":%d,"public_key":%s,"seq":%d,"v":1}`,
		r.ExpiresAt, q(r.Host), r.IssuedAt, r.Port, q(r.PublicKey), r.Seq)
}

// signStunsRegistration builds the POST body for host:port at unix time now, signed with key.
// SECURITY: the signature covers every field with a domain prefix, so it cannot be reused as another kind of
// message (CWE-345); seq = now so the registry refuses any replay of an older body (CWE-294).
func signStunsRegistration(key ed25519.PrivateKey, host string, port int, now int64) []byte {
	r := stunsRegistration{Host: host, Port: port, PublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		Seq: now, IssuedAt: now, ExpiresAt: now + stunsRegLifetime}
	c := r.canonical()
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(stunsRegPrefix+c)))
	// The body is the canonical object with "sig" added at the end (any key order is fine for the registry).
	return []byte(c[:len(c)-1] + `,"sig":"` + sig + `"}`)
}

// stunsConfig is what both commands need, after checking.
type stunsConfig struct {
	host     string
	port     int
	key      ed25519.PrivateKey
	register *url.URL // nil: do not register
	client   *http.Client
}

// envOr returns the environment value of name, or def when it is unset or empty.
func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// registryEndpoint checks raw and returns its /v1/stuns/register URL.
// SECURITY: https only unless allowHTTP (INSECURE — DEV ONLY); no credentials, query or fragment (CWE-319, CWE-522).
func registryEndpoint(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("--registry must be an https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("--registry must not hold credentials, a query or a fragment")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	default:
		return nil, errors.New("--registry must be https (http only with --allow-http, INSECURE — DEV ONLY)")
	}
	return u.JoinPath("v1", "stuns", "register"), nil
}

// stunsClient is the HTTP client for the registry: verified TLS 1.2+, the system roots or only the CAs in caFile
// (a private test CA), no redirects, timeouts.
func stunsClient(caFile string) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: NIST SP 800-52r2; system roots unless --ca
	if caFile != "" {
		pool, err := reach.LoadCAFile(caFile)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tc, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second,
		// SECURITY: never follow a redirect with the signed body (CWE-601).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// postRegistration sends one registration and returns the HTTP status and the registry's error code ("" on 200).
func postRegistration(ctx context.Context, c stunsConfig, now int64) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.register.String(), bytes.NewReader(signStunsRegistration(c.key, c.host, c.port, now)))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "p2preach/"+version)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", errors.New("registry not reachable")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, stunsMaxAnswer))
	var ans struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &ans)
	code := ""
	if resp.StatusCode != http.StatusOK {
		code = "unknown"
		if errCodeRE.MatchString(ans.Error) {
			code = ans.Error
		}
	}
	return resp.StatusCode, code, nil
}

// parseStunsFlags reads the shared flags of both commands (flag value, else STUNS_* environment, else default).
// needRegistry: stuns-register needs one; stuns runs without (responder only).
func parseStunsFlags(fs *flag.FlagSet, args []string, needRegistry bool, stderr io.Writer) (stunsConfig, bool) {
	host := fs.String("public-host", envOr("STUNS_PUBLIC_HOST", ""), "the DNS-only name or IPv4 apps use for this server (STUNS_PUBLIC_HOST)")
	port := fs.Int("public-port", 0, "the public UDP port (STUNS_PUBLIC_PORT, default 3478)")
	keyFile := fs.String("key-file", envOr("STUNS_KEY_FILE", ""), "this server's key: 64 hex seed, mode 0600 (STUNS_KEY_FILE)")
	createKey := fs.Bool("create-key", envOr("STUNS_CREATE_KEY", "") == "1", "create the key file when it does not exist (STUNS_CREATE_KEY=1)")
	registry := fs.String("registry", envOr("STUNS_REGISTRY_URL", defaultStunsRegistryURL), "the master registry, https (STUNS_REGISTRY_URL)")
	caFile := fs.String("ca", envOr("STUNS_CA_FILE", ""), "PEM CA bundle for the registry instead of the system roots (STUNS_CA_FILE)")
	allowHTTP := fs.Bool("allow-http", envOr("STUNS_ALLOW_HTTP", "") == "1", "INSECURE — DEV ONLY: allow a plain http registry (STUNS_ALLOW_HTTP=1)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return stunsConfig{}, false
	}
	p := *port
	if p == 0 {
		v, err := strconv.Atoi(envOr("STUNS_PUBLIC_PORT", "3478"))
		if err != nil {
			v = -1
		}
		p = v
	}
	c := stunsConfig{host: strings.ToLower(strings.TrimSpace(*host)), port: p}
	if *registry == "" {
		if needRegistry {
			fmt.Fprintln(stderr, "p2preach: --registry is required")
			return c, false
		}
		return c, true // responder only: no host, key or client needed
	}
	// SECURITY: fail closed on every value before anything is sent (CWE-20).
	if !validStunsHost(c.host) {
		fmt.Fprintln(stderr, "p2preach: --public-host must be a lower-case host name or IPv4 address (STUNS_PUBLIC_HOST)")
		return c, false
	}
	if c.port < 1 || c.port > 65535 {
		fmt.Fprintln(stderr, "p2preach: --public-port must be 1-65535")
		return c, false
	}
	u, err := registryEndpoint(*registry, *allowHTTP)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return c, false
	}
	c.register = u
	if u.Scheme == "http" {
		// SECURITY-WARNING: the registration travels unencrypted; only for a private test network (INSECURE — DEV ONLY).
		fmt.Fprintln(stderr, "p2preach: --allow-http: INSECURE — DEV ONLY, registering over plain http")
	}
	if *keyFile == "" {
		fmt.Fprintln(stderr, "p2preach: --key-file is required to register (create one with --create-key or p2preach keygen)")
		return c, false
	}
	var created bool
	if *createKey {
		c.key, created, err = reach.LoadOrCreateSeedKey(*keyFile)
	} else {
		c.key, err = reach.LoadSeedKey(*keyFile)
	}
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: key file:", err)
		return c, false
	}
	if created {
		fmt.Fprintln(stderr, "p2preach: created a new Stuns key")
	}
	if c.client, err = stunsClient(*caFile); err != nil {
		fmt.Fprintln(stderr, "p2preach: --ca:", err)
		return c, false
	}
	return c, true
}

// stunsRegisterCmd posts one registration (p2preach stuns-register). Exit 0 when the registry listed it (200).
func stunsRegisterCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stuns-register", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c, ok := parseStunsFlags(fs, args, true, stderr)
	if !ok {
		return 2
	}
	status, code, err := postRegistration(context.Background(), c, time.Now().Unix())
	if err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	fmt.Fprintf(stdout, "status %d %s\n", status, code)
	if status != http.StatusOK {
		return 1
	}
	return 0
}

// stunsCmd runs P2P-AI-Stuns: the STUN responder plus the register loop, until SIGINT or SIGTERM.
func stunsCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("stuns", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", envOr("STUNS_LISTEN", ":3478"), "UDP address to answer on (STUNS_LISTEN)")
	interval := fs.Int("interval", 0, "seconds between registrations, 60-600 (STUNS_INTERVAL_S, default 300)")
	perSource := fs.Int("per-source", 10, "answers per second per source /24 or /56, 1-1000")
	global := fs.Int("global", 2000, "answers per second in total, 1-100000")
	c, ok := parseStunsFlags(fs, args, false, stderr)
	if !ok {
		return 2
	}
	every := *interval
	if every == 0 {
		v, err := strconv.Atoi(envOr("STUNS_INTERVAL_S", "300"))
		if err != nil {
			v = -1
		}
		every = v
	}
	// SECURITY: bounded values only (NIST CM-6, SC-5); a registration lives 900 s, so 600 s still refreshes in time.
	if every < 60 || every > 600 || *perSource < 1 || *perSource > 1000 || *global < 1 || *global > 100000 {
		fmt.Fprintln(stderr, "p2preach: --interval must be 60-600, --per-source 1-1000 and --global 1-100000")
		return 2
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	defer pc.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := reach.NewResponder(reach.ResponderConfig{PerSourcePerSec: *perSource, GlobalPerSec: *global})
	fmt.Fprintf(stderr, "p2preach %s: P2P-AI-Stuns responder on %s\n", version, pc.LocalAddr())
	served := make(chan error, 1)
	go func() { served <- r.Serve(ctx, pc) }()

	if c.register == nil {
		fmt.Fprintln(stderr, "p2preach: no registry set: answering STUN only, not listed by the master (dormant until a release ships the master address)")
	} else {
		fmt.Fprintf(stderr, "p2preach: registering %s:%d with %s every %d s, key %s\n", c.host, c.port, c.register.Host, every,
			base64.StdEncoding.EncodeToString(c.key.Public().(ed25519.PublicKey)))
		go stunsLoop(ctx, c, time.Duration(every)*time.Second, stderr)
	}
	err = <-served
	stop() // the responder ended: stop registering too (fail closed: the entry expires)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	st := r.Stats()
	// SECURITY: counts only, never addresses (CWE-532).
	fmt.Fprintf(stderr, "p2preach: stopped; answered %d, dropped %d, rate-limited %d\n", st.Answered, st.Dropped, st.Limited)
	return 0
}

// stunsLoop registers now (after a short start delay, so the responder is up for the registry's probe) and then
// every `every`; after a failure it retries sooner (5 s, 10 s, 20 s, 40 s, then `every`), because the registry may
// still be starting or its once-a-minute probe pacing may have refused this try.
func stunsLoop(ctx context.Context, c stunsConfig, every time.Duration, stderr io.Writer) {
	wait, fails := 2*time.Second, 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		status, code, err := postRegistration(ctx, c, time.Now().Unix())
		switch {
		case err != nil:
			fmt.Fprintln(stderr, "p2preach: stuns-register:", err)
		case status == http.StatusOK:
			fmt.Fprintln(stderr, "p2preach: stuns-register: listed")
		default:
			fmt.Fprintf(stderr, "p2preach: stuns-register: refused, status %d %s\n", status, code)
		}
		if err == nil && status == http.StatusOK {
			fails, wait = 0, every
			continue
		}
		fails++
		wait = every
		if fails <= 4 {
			if d := (5 * time.Second) << (fails - 1); d < every {
				wait = d
			}
		}
	}
}
