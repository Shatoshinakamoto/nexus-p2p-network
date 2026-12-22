package reach

// relayallow.go: the dial allow-list mode of the relay (plan row SHP-N2, docs/features/relay-dial-allow-list.md;
// concept from Sheprd's blind relay, Apache-2.0, ideas only, no code copied, credited in CREDITS.md).
//
// A gateway (or any node holding a tunnel) registers with the relay under the SHA-256 of its Ed25519 public key (its
// "route") and gives the relay the public keys of the devices allowed to dial it. A dialer proves possession of its
// own key by signing a relay-issued nonce; any dialer whose key is not on the route's list hears "offline", exactly as
// if the route were not there. Removing a key from the list closes that key's live sessions at once. The relay keeps
// no accounts and no files: every list lives in memory and is gone when the route's control channel ends.
//
// Inputs / trust boundaries: every byte on the relay port is untrusted internet input. The gateway is trusted only for
// its own route (it proved its key at registration, relayproto.go); a dialer is trusted for nothing beyond the key it
// proves. The relay never sees plaintext: the dialer's own TLS runs end to end to the gateway inside the stream.
// Outputs: spliced byte streams; counters (DialAllowMetrics) and log lines with outcomes only, never addresses,
// route ids, dialer keys or payload (CWE-532, CWE-200, NIST AU-3).
//
// Security controls:
//   - CWE-287, CWE-290, CWE-294: a dial proof is an Ed25519 signature over a fresh 256-bit crypto/rand nonce, the
//     relay's own name, the route and the port, so it cannot be replayed at another relay, for another route or port,
//     or later.
//   - CWE-203, CWE-204 (no oracle): an absent route and a key that is not allowed get the same answer ("ERR offline"),
//     after the same steps (rate check, proof, one map lookup under the same lock); busy / timeout answers exist only
//     for dialers that are on the list.
//   - CWE-613, NIST AC-2(3)/AC-12: a removed key's live sessions are closed when the new list arrives; a route whose
//     control channel ends drops its list and closes every live session (no stale grants).
//   - CWE-400, CWE-770, NIST SC-5: at most 64 keys per route; caps on dials per minute and live sessions per source
//     /24 or /56, sessions per route, bytes per second per route (token bucket), and idle time per stream.
//   - CWE-20: strict lines and JSON (unknown fields refused), canonical base64 keys of exactly 32 bytes, 64 lower-case
//     hex routes, canonical ports.
//   - Memory only (NIST SC-28 by absence of data at rest; CWE-312): no field of this mode is ever written to disk.
//   - Allow-list lookups compare public keys (not secrets), so a map lookup is used; nothing secret is compared here
//     (constant-time comparison is not needed, CWE-208 does not apply).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, crypto/rand).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxDialAllowKeys is the most device keys one route may allow (CWE-770).
	MaxDialAllowKeys = 64
	// maxAllowMsg bounds the allow message: 64 keys of 44 base64 characters plus JSON fit well inside (CWE-400).
	maxAllowMsg   = 4096
	dialSigPrefix = "P2PREACH-DIAL-V1\n"
	// minRouteBytesPerSec keeps a misconfigured bandwidth cap from stalling every stream.
	minRouteBytesPerSec = 64 << 10
)

// routeIDRe is a full SHA-256 in lower-case hex (64 characters).
var routeIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrOffline is returned by DialDevice when the relay answers "offline": the target is not registered there, or this
// dialer's key is not on its allow-list. The two cases are indistinguishable by design.
var ErrOffline = errors.New("reach: target offline")

// RouteIDOf is the route id of a node's Ed25519 public key on an allow-list relay: the full SHA-256, in lower-case
// hex. The relay needs nothing more than this to route a dial.
func RouteIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// dialPayload is the text a dialer signs: the relay's nonce and name, the route and the port.
func dialPayload(nonce, relay, route string, port int) []byte {
	return []byte(dialSigPrefix + nonce + "\n" + relay + "\n" + route + "\n" + strconv.Itoa(port))
}

// decodeKey decodes one canonical standard base64 Ed25519 public key.
//
// Security: exactly 32 bytes and the canonical spelling only, so one key has one text (CWE-20, CWE-180).
func decodeKey(s string) (ed25519.PublicKey, bool) {
	if len(s) != base64.StdEncoding.EncodedLen(ed25519.PublicKeySize) {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// verifyDialProof checks a dialer's proof against the challenge the relay sent and returns the dialer's key.
//
// Security: strict message shape (only t, public_key and sig set); the signature must cover this relay's nonce and
// name, the route and the port (CWE-287, CWE-294, CWE-347).
func verifyDialProof(m controlMsg, nonce, relay, route string, port int) (ed25519.PublicKey, bool) {
	if !reflect.DeepEqual(m, controlMsg{T: "dial", PublicKey: m.PublicKey, Sig: m.Sig}) {
		return nil, false
	}
	pub, ok := decodeKey(m.PublicKey)
	if !ok {
		return nil, false
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, false
	}
	if !ed25519.Verify(pub, dialPayload(nonce, relay, route, port), sig) {
		return nil, false
	}
	return pub, true
}

// dialKey is a device public key as a map key.
type dialKey [ed25519.PublicKeySize]byte

// parseAllowMsg checks a gateway's allow message and returns the set of allowed keys.
//
// Security: strict shape (only t and keys), at most MaxDialAllowKeys canonical keys; duplicates are folded. Any
// problem returns false and the relay ends the registration (fail closed, CWE-20, CWE-770).
func parseAllowMsg(m controlMsg) (map[dialKey]bool, bool) {
	if !reflect.DeepEqual(m, controlMsg{T: "allow", Keys: m.Keys}) || len(m.Keys) > MaxDialAllowKeys {
		return nil, false
	}
	out := make(map[dialKey]bool, len(m.Keys))
	for _, s := range m.Keys {
		pub, ok := decodeKey(s)
		if !ok {
			return nil, false
		}
		out[dialKey(pub)] = true
	}
	return out, true
}

// DialAllowList is the gateway side's list of device keys allowed to dial it through allow-list relays. Set it in
// TunnelConfig.DialAllow; every change is sent to the relay at once, which closes removed devices' sessions.
// It is safe for concurrent use.
type DialAllowList struct {
	mu      sync.Mutex
	keys    []string      // canonical base64, deduplicated, in the caller's order
	changed chan struct{} // closed and replaced by every Set, so the tunnels to all relays see it (SHP-N4)
}

// NewDialAllowList returns a list holding keys (see Set for the rules).
func NewDialAllowList(keys []ed25519.PublicKey) (*DialAllowList, error) {
	a := &DialAllowList{changed: make(chan struct{})}
	if err := a.Set(keys); err != nil {
		return nil, err
	}
	return a, nil
}

// Set replaces the list. An empty list is allowed and means no device may dial (deny by default).
//
// Security: at most MaxDialAllowKeys keys of exactly 32 bytes; a bad list changes nothing (fail closed, CWE-20).
func (a *DialAllowList) Set(keys []ed25519.PublicKey) error {
	if len(keys) > MaxDialAllowKeys {
		return fmt.Errorf("reach: at most %d device keys", MaxDialAllowKeys)
	}
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return errors.New("reach: a device key is not a 32-byte Ed25519 public key")
		}
		s := base64.StdEncoding.EncodeToString(k)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	a.mu.Lock()
	a.keys = out
	// SECURITY: a broadcast: with several relays each one must hear of a removal (CWE-613, NIST AC-2(3)).
	close(a.changed)
	a.changed = make(chan struct{})
	a.mu.Unlock()
	return nil
}

// Len is the number of keys on the list.
func (a *DialAllowList) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.keys)
}

// message is the allow message for the current list, and a channel that closes at the next change after it. Both are
// taken under one lock, so no change falls between them.
func (a *DialAllowList) message() (controlMsg, <-chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return controlMsg{T: "allow", Keys: append([]string(nil), a.keys...)}, a.changed
}

// DialAllowMetrics are the allow-list mode's counters. They hold counts only: no address, route id, key or payload
// (CWE-532, CWE-200). DialsOffline counts absent routes and refused keys together, so not even the operator's
// counters separate the two.
type DialAllowMetrics struct {
	Routes          int    // routes registered now
	Sessions        int    // live allow-listed sessions now
	AllowUpdates    uint64 // allow lists received
	DialsOK         uint64 // dials spliced to a gateway
	DialsOffline    uint64 // absent route or key not allowed
	DialsBadProof   uint64 // malformed request or bad signature
	DialsRateLimit  uint64 // refused by the per-source dial or session caps
	DialsBusy       uint64 // per-route cap or the gateway's queue full (allowed dialers only)
	DialsTimeout    uint64 // the gateway did not open its data connection in time
	SessionsRevoked uint64 // live sessions closed by a list change or a route leaving
	BytesRelayed    uint64 // both directions, all allow-listed sessions
}

// allowCounters are the live counters behind DialAllowMetrics.
type allowCounters struct {
	updates, ok, offline, badProof, rateLimit, busy, timeout, revoked, bytes atomic.Uint64
}

// DialAllowMetrics returns a snapshot of the allow-list counters.
func (r *Relay) DialAllowMetrics() DialAllowMetrics {
	r.mu.Lock()
	routes := len(r.routes)
	sessions := 0
	for _, ds := range r.routeDials {
		sessions += len(ds)
	}
	r.mu.Unlock()
	m := &r.allowM
	return DialAllowMetrics{Routes: routes, Sessions: sessions, AllowUpdates: m.updates.Load(), DialsOK: m.ok.Load(),
		DialsOffline: m.offline.Load(), DialsBadProof: m.badProof.Load(), DialsRateLimit: m.rateLimit.Load(),
		DialsBusy: m.busy.Load(), DialsTimeout: m.timeout.Load(), SessionsRevoked: m.revoked.Load(),
		BytesRelayed: m.bytes.Load()}
}

// allowedDial is one live allow-listed session; revoke closes it once.
type allowedDial struct {
	key     dialKey
	revoked chan struct{}
	once    sync.Once
}

func (d *allowedDial) revoke() bool {
	done := false
	d.once.Do(func() { close(d.revoked); done = true })
	return done
}

// setAllow installs a route's new list and closes the sessions of keys no longer on it.
//
// Security: only the session that currently owns the route may change its list (an old control channel replaced by
// a newer registration cannot, CWE-367); revoked sessions are closed before this returns (CWE-613).
func (r *Relay) setAllow(s *gwSession, allow map[dialKey]bool) {
	r.mu.Lock()
	if r.routes[s.route] != s {
		r.mu.Unlock()
		return
	}
	s.allow = allow
	var gone []*allowedDial
	for d := range r.routeDials[s.route] {
		if !allow[d.key] {
			gone = append(gone, d)
		}
	}
	r.mu.Unlock()
	r.allowM.updates.Add(1)
	r.revokeAll(gone)
}

// dropRoute forgets a route that left (not replaced) and closes all its live sessions: with no control channel the
// relay can no longer hear revocations, so it fails closed.
func (r *Relay) dropRoute(s *gwSession) {
	r.mu.Lock()
	if r.routes[s.route] != s {
		r.mu.Unlock()
		return
	}
	delete(r.routes, s.route)
	var gone []*allowedDial
	for d := range r.routeDials[s.route] {
		gone = append(gone, d)
	}
	r.mu.Unlock()
	r.revokeAll(gone)
}

func (r *Relay) revokeAll(ds []*allowedDial) {
	for _, d := range ds {
		if d.revoke() {
			r.allowM.revoked.Add(1)
		}
	}
}

// serveDialKey runs one "DIALK <route> <port>" request (allow-list mode only).
func (r *Relay) serveDialKey(c *tls.Conn, br *bufio.Reader, rest string, from net.Addr) {
	route, portText, _ := strings.Cut(rest, " ")
	port, err := strconv.Atoi(portText)
	if !routeIDRe.MatchString(route) || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		r.allowM.badProof.Add(1)
		_, _ = io.WriteString(c, "ERR bad_request\n")
		return
	}
	// One deadline for the proof, the wait for the gateway and the answer; cleared once the stream is spliced.
	_ = c.SetDeadline(time.Now().Add(r.cfg.HandshakeWait + r.cfg.ConnectTimeout + 5*time.Second))
	if !r.allowDial(from) {
		r.allowM.rateLimit.Add(1)
		_, _ = io.WriteString(c, "ERR rate_limited\n")
		r.cfg.Logf("reach relay kind=dialk outcome=refused:rate")
		return
	}
	src, err := netip.ParseAddrPort(from.String())
	if err != nil {
		return
	}
	srcKey := sourceKey(src.Addr())
	// SECURITY: the proof is asked for before the route is looked at, for every dialer, so the steps (and their
	// time) are the same whether the route exists or not (CWE-208, CWE-203).
	nb := make([]byte, 32)
	if _, err := rand.Read(nb); err != nil { // SECURITY: crypto/rand nonce (CWE-330)
		return
	}
	nonce := hex.EncodeToString(nb)
	if writeMsg(c, controlMsg{T: "challenge", Nonce: nonce, Relay: r.cfg.Name}) != nil {
		return
	}
	m, err := readMsg(br)
	if err != nil {
		r.allowM.badProof.Add(1)
		return
	}
	pub, ok := verifyDialProof(m, nonce, r.cfg.Name, route, port)
	if !ok {
		r.allowM.badProof.Add(1)
		_, _ = io.WriteString(c, "ERR bad_request\n")
		r.cfg.Logf("reach relay kind=dialk outcome=refused:proof")
		return
	}
	d := &allowedDial{key: dialKey(pub), revoked: make(chan struct{})}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil { // SECURITY: crypto/rand connection ids (CWE-330)
		return
	}
	connID := hex.EncodeToString(b)
	ch := make(chan net.Conn)

	r.mu.Lock()
	// SECURITY: the per-source session cap is checked before the route, so it answers the same for every route.
	if r.srcActive[srcKey] >= r.cfg.MaxPerSource || (r.srcActive[srcKey] == 0 && len(r.srcActive) >= 65536) {
		r.mu.Unlock()
		r.allowM.rateLimit.Add(1)
		_, _ = io.WriteString(c, "ERR rate_limited\n")
		r.cfg.Logf("reach relay kind=dialk outcome=refused:rate")
		return
	}
	s := r.routes[route]
	// SECURITY: one lookup decides both "absent" and "not allowed"; both answer "offline" (CWE-203, CWE-204).
	if s == nil || !s.allow[d.key] {
		r.mu.Unlock()
		r.allowM.offline.Add(1)
		_, _ = io.WriteString(c, "ERR offline\n")
		r.cfg.Logf("reach relay kind=dialk outcome=offline")
		return
	}
	if s.active >= r.cfg.MaxPerGW { // SECURITY: per-route cap (CWE-770)
		r.mu.Unlock()
		r.allowM.busy.Add(1)
		_, _ = io.WriteString(c, "ERR busy\n")
		r.cfg.Logf("reach relay kind=dialk outcome=refused:busy")
		return
	}
	s.active++
	r.srcActive[srcKey]++
	r.pend[connID] = ch
	if r.routeDials[route] == nil {
		r.routeDials[route] = map[*allowedDial]struct{}{}
	}
	r.routeDials[route][d] = struct{}{}
	budget := s.budget
	gwID := s.id
	r.mu.Unlock()
	defer func() {
		r.closePending(gwID, connID)
		r.mu.Lock()
		if r.srcActive[srcKey]--; r.srcActive[srcKey] <= 0 {
			delete(r.srcActive, srcKey)
		}
		if ds := r.routeDials[route]; ds != nil {
			delete(ds, d)
			if len(ds) == 0 {
				delete(r.routeDials, route)
			}
		}
		r.mu.Unlock()
	}()

	select {
	case s.out <- controlMsg{T: "connect", ID: connID, Port: port}:
	default:
		r.allowM.busy.Add(1)
		_, _ = io.WriteString(c, "ERR busy\n")
		return
	}
	var data net.Conn
	select {
	case data = <-ch:
	case <-time.After(r.cfg.ConnectTimeout):
		r.allowM.timeout.Add(1)
		_, _ = io.WriteString(c, "ERR timeout\n")
		r.cfg.Logf("reach relay kind=dialk outcome=failed:timeout")
		return
	case <-d.revoked: // removed from the list (or the route left) while waiting
		_, _ = io.WriteString(c, "ERR offline\n")
		return
	case <-s.done:
		_, _ = io.WriteString(c, "ERR offline\n")
		return
	}
	defer data.Close()
	if _, err := io.WriteString(c, "OK\n"); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	// SECURITY: a revocation closes both sides of the live stream at once (CWE-613).
	spliced := make(chan struct{})
	go func() {
		select {
		case <-d.revoked:
			_ = c.Close()
			_ = data.Close()
		case <-spliced:
		}
	}()
	start := time.Now()
	up, down := spliceLimited(c, br, data, r.cfg.IdleTimeout, budget)
	close(spliced)
	r.allowM.ok.Add(1)
	r.allowM.bytes.Add(uint64(up + down))
	// SECURITY: outcome and sizes only; no route, key or address (CWE-532).
	r.cfg.Logf("reach relay kind=dialk outcome=ok bytes_up=%d bytes_down=%d ms=%d", up, down, time.Since(start).Milliseconds())
}

// byteBudget is a token bucket shared by every stream of one route (both directions).
type byteBudget struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	tokens float64
	last   time.Time
}

func newByteBudget(rate int64) *byteBudget {
	return &byteBudget{rate: float64(rate), tokens: float64(rate), last: time.Now()}
}

// take spends n bytes and sleeps while the bucket is in debt (at most n/rate, a fraction of a second for one buffer).
func (b *byteBudget) take(n int) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	now := time.Now()
	b.tokens = min(b.rate, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	b.tokens -= float64(n)
	var wait time.Duration
	if b.tokens < 0 {
		wait = time.Duration(-b.tokens / b.rate * float64(time.Second))
	}
	b.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
}

// DialDevice connects to port on the node whose public key is target, through the first allow-list relay that
// answers, proving this dialer's key (DialerKey). It returns ErrOffline when every relay says the target is offline.
// There is no punch and no rendezvous on this path: the relay is the only one that checks the allow-list.
func (d *Dialer) DialDevice(ctx context.Context, target ed25519.PublicKey, port int) (net.Conn, error) {
	if len(d.DialerKey) != ed25519.PrivateKeySize || len(target) != ed25519.PublicKeySize || port < 1 || port > 65535 {
		return nil, errors.New("reach: DialDevice needs the dialer's key, a 32-byte target key and a port")
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	route := RouteIDOf(target)
	return d.tryRelays(ctx, func(r RelayEndpoint) (net.Conn, error) {
		return dialViaAllow(ctx, r, d.RootCAs, timeout, d.DialerKey, route, port)
	})
}

// dialViaAllow runs one DIALK exchange with one relay.
//
// Security: the relay must name itself as the host this dialer verified (TLS), and the signature covers that name, so
// a proof cannot be forwarded to another relay (CWE-294); answers are bounded lines (CWE-400).
func dialViaAllow(ctx context.Context, r RelayEndpoint, roots *x509.CertPool, timeout time.Duration, key ed25519.PrivateKey,
	route string, port int) (net.Conn, error) {
	c, err := dialEndpoint(ctx, r, roots, timeout)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { _ = c.Close(); return nil, err }
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(c, "DIALK "+route+" "+strconv.Itoa(port)+"\n"); err != nil {
		return fail(err)
	}
	br := bufio.NewReaderSize(c, 4096)
	// A refusal before the proof (bad request, rate limit) is a plain "ERR <code>" line instead of a challenge.
	if head, err := br.Peek(4); err == nil && string(head) == "ERR " {
		line, err := readLine(br)
		if err != nil {
			return fail(err)
		}
		return fail(relayRefusal(line))
	}
	ch, err := readMsg(br)
	if err != nil {
		return fail(err)
	}
	if ch.T != "challenge" || !nonceRe.MatchString(ch.Nonce) || ch.Relay != r.Name {
		return fail(errors.New("reach: bad challenge from relay"))
	}
	pub := key.Public().(ed25519.PublicKey)
	proof := controlMsg{T: "dial", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, dialPayload(ch.Nonce, r.Name, route, port)))}
	if err := writeMsg(c, proof); err != nil {
		return fail(err)
	}
	line, err := readLine(br)
	if err != nil {
		return fail(err)
	}
	if line != "OK" {
		return fail(relayRefusal(line))
	}
	_ = c.SetDeadline(time.Time{})
	return &bufConn{Conn: c, r: br}, nil
}

// relayRefusal turns a relay's "ERR <code>" line into ErrOffline or a wrapped ErrRelayRefused; a code of any other
// shape is reported as "unknown" (the relay's text is never echoed, CWE-117).
func relayRefusal(line string) error {
	code, _ := strings.CutPrefix(line, "ERR ")
	if code == "offline" {
		return ErrOffline
	}
	if !regexpCode.MatchString(code) {
		code = "unknown"
	}
	return fmt.Errorf("%w: %s", ErrRelayRefused, code)
}

// ParseDialAllowKeys reads device public keys for a gateway's allow-list: one canonical base64 Ed25519 key per line,
// '#' starts a comment, at most MaxDialAllowKeys keys. Any other line is an error (fail closed, CWE-20).
func ParseDialAllowKeys(text string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, ok := decodeKey(line)
		if !ok {
			return nil, fmt.Errorf("line %d is not a base64 Ed25519 public key", i+1)
		}
		if len(out) >= MaxDialAllowKeys {
			return nil, fmt.Errorf("at most %d keys", MaxDialAllowKeys)
		}
		out = append(out, k)
	}
	return out, nil
}

// ParsePublicKey decodes one canonical base64 Ed25519 public key (a target's key for DialDevice).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	k, ok := decodeKey(strings.TrimSpace(s))
	if !ok {
		return nil, errors.New("reach: not a base64 Ed25519 public key")
	}
	return k, nil
}

// LoadDialAllowFile reads a gateway's allow-list file (ParseDialAllowKeys format, at most 64 KiB). The file holds
// public keys only, so it need not be private; it must be a regular file (readBoundedFile).
func LoadDialAllowFile(path string) ([]ed25519.PublicKey, error) {
	b, err := readBoundedFile(path, 64<<10, false)
	if err != nil {
		return nil, err
	}
	return ParseDialAllowKeys(string(b))
}
