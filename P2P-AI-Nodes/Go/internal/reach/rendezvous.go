package reach

// rendezvous.go: phase 3b of docs/features/nat-traversal-design.md (ADR-026, section 4.4): an HTTPS rendezvous that
// carries the punch signaling of phase 2 when no relay can (the relay is down, refuses, or the gateway holds no tunnel
// there). Pheonix's choice of 2026-11-17: relays keep doing the signaling and the rendezvous is a second, independent
// path ("Both so there is fallbacks"). The same protocol runs on the Go hub (P2P-AI-Gateways), on the TypeScript
// discovery directory and in `p2preach rendezvous`; docs/features/reach-rendezvous.md is the specification and
// decentralized/protocol/vectors/reach-rendezvous.json holds the shared test vectors.
//
//	gateway agent                            rendezvous                          dialer agent
//	POST /v1/reach/register (signed) ---->   token (10 min)
//	GET  /v1/reach/inbox (long poll) ---->   <---------------------------------- POST /v1/reach/connect {nonce, cands}
//	     <---- {offers:[{offer_id, nonce, cands(kept)}]}
//	POST /v1/reach/answer {offer_id, answer (gateway-signed, as on the relay)} ---> 200 {answer}
//	both sides probe and the dialer opens QUIC, exactly as in punch.go.
//
// Inputs / trust boundaries: every request is untrusted. The rendezvous is not a trust anchor: it can drop or delay
// messages, but it cannot forge an answer (signed by the gateway key, checked by the dialer against the gateway id it
// was asked to reach, punch.go checkAnswer) or a registration (signed by the gateway key over its id, a fresh nonce,
// an expiry and this rendezvous's host name).
// Outputs: JSON answers with fixed error codes; log lines with gateway ids and outcomes, never addresses (CWE-532).
//
// Security controls (design section 5.1):
//   - R1, CWE-290, CWE-294, CWE-345: registration signature over "P2PREACH-RV-REG-V1", the id, a 64-hex nonce, the
//     expiry (at most 120 s ahead) and the host the agent addressed, so a captured registration cannot be replayed
//     here after it expires, nor at another rendezvous; seen nonces are kept until they expire. The id must be the
//     hash of the key. The token is 32 random bytes, compared in constant time (CWE-208).
//   - R4, CWE-406, CWE-918: the dialer's candidates are kept only when their address is the one its HTTPS connection
//     came from, or private (the same rule as the relay), so the rendezvous cannot be used to aim probes elsewhere.
//   - R6, CWE-400, CWE-770: bodies at most 4 KiB, at most MaxGateways registrations, 8 offers waiting per gateway,
//     one long poll per gateway (a new poll ends the old one), connect requests per source address per minute, fixed
//     waits (poll 25 s, answer 6 s), and stale state swept on every request.
//   - CWE-20: every field is pattern- and size-checked; unknown JSON fields are refused.
//
// Dependencies: Go standard library only (net/http, crypto/ed25519).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	rvRegPrefix     = "P2PREACH-RV-REG-V1"
	rvMaxBody       = 4096
	rvMaxAnswer     = 3072
	rvTokenTTL      = 10 * time.Minute
	rvMaxExpiry     = 120 * time.Second
	rvPollWait      = 25 * time.Second
	rvAnswerWait    = 6 * time.Second
	rvOffersPerGW   = 8
	rvConnectPerMin = 30
)

// RendezvousRegPayload is the exact byte string a gateway signs to register at a rendezvous (shared vectors).
func RendezvousRegPayload(gatewayID, nonce string, expiresAt int64, host string) []byte {
	return []byte(rvRegPrefix + "\n" + gatewayID + "\n" + nonce + "\n" + strconv.FormatInt(expiresAt, 10) + "\n" + host)
}

// ---- the server ---------------------------------------------------------------------------------------------------

// RendezvousConfig sets the server's limits. Zero values take the defaults.
type RendezvousConfig struct {
	MaxGateways   int                              // registrations at once (default 1024)
	ConnectPerMin int                              // connect requests per source address per minute (default 30)
	PollWait      time.Duration                    // long-poll length (default 25 s)
	AnswerWait    time.Duration                    // how long a connect waits for the gateway (default 6 s)
	Host          string                           // the host name registrations must sign; empty = the request's Host
	AllowLoopback bool                             // tests only: loopback candidates
	Now           func() time.Time                 // tests
	Logf          func(format string, args ...any) // nil = quiet
}

type rvOffer struct {
	ID    string   `json:"offer_id"`
	Nonce string   `json:"nonce"`
	Cands []string `json:"cands"`
	// Phase 7 (turn.go): the dialer's TURN relayed candidates and its request for lent TURN access.
	TurnCands []string `json:"turn_cands,omitempty"`
	TurnLend  bool     `json:"turn_lend,omitempty"`
}

type rvGateway struct {
	token   string
	expires time.Time
	offers  chan rvOffer
	poll    chan struct{} // closed to end the current long poll
	pending int
}

type rvPending struct {
	gateway string
	ch      chan json.RawMessage
}

// Rendezvous is the /v1/reach/* handler. Mount it at the root of an HTTPS server (or behind a TLS-terminating proxy
// that keeps the Host header).
type Rendezvous struct {
	cfg     RendezvousConfig
	mu      sync.Mutex
	gws     map[string]*rvGateway
	tokens  map[string]string // token -> gateway id
	pending map[string]*rvPending
	nonces  map[string]time.Time
	rate    map[netip.Addr]*rvBudget
}

// NewRendezvous returns a rendezvous handler with cfg's limits.
func NewRendezvous(cfg RendezvousConfig) *Rendezvous {
	if cfg.MaxGateways <= 0 {
		cfg.MaxGateways = 1024
	}
	if cfg.ConnectPerMin <= 0 {
		cfg.ConnectPerMin = rvConnectPerMin
	}
	if cfg.PollWait <= 0 {
		cfg.PollWait = rvPollWait
	}
	if cfg.AnswerWait <= 0 {
		cfg.AnswerWait = rvAnswerWait
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Rendezvous{cfg: cfg, gws: map[string]*rvGateway{}, tokens: map[string]string{}, pending: map[string]*rvPending{},
		nonces: map[string]time.Time{}, rate: map[netip.Addr]*rvBudget{}}
}

func rvSend(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func rvErr(w http.ResponseWriter, status int, code string) {
	rvSend(w, status, map[string]string{"error": code})
}

// rvDecode reads a JSON body strictly: at most 4 KiB, application/json, no unknown fields, nothing after it.
func rvDecode(r *http.Request, v any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, rvMaxBody+1))
	if err != nil || len(b) > rvMaxBody {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.More() {
		return false
	}
	return true
}

// ServeHTTP routes /v1/reach/register, /inbox, /answer and /connect; anything else is 404.
func (z *Rendezvous) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	z.sweep()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/reach/register":
		z.register(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/reach/inbox":
		z.inbox(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/reach/answer":
		z.answer(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/reach/connect":
		z.connect(w, r)
	default:
		rvErr(w, http.StatusNotFound, "not_found")
	}
}

// sweep drops expired registrations and nonces (bounded state, CWE-770).
func (z *Rendezvous) sweep() {
	now := z.cfg.Now()
	z.mu.Lock()
	defer z.mu.Unlock()
	for id, g := range z.gws {
		if now.After(g.expires) {
			delete(z.tokens, g.token)
			delete(z.gws, id)
			close(g.poll)
		}
	}
	for n, exp := range z.nonces {
		if now.After(exp) {
			delete(z.nonces, n)
		}
	}
}

type rvRegister struct {
	V         int    `json:"v"`
	GatewayID string `json:"gateway_id"`
	PublicKey string `json:"public_key"`
	Nonce     string `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"`
	Sig       string `json:"sig"`
}

func (z *Rendezvous) register(w http.ResponseWriter, r *http.Request) {
	var m rvRegister
	if !rvDecode(r, &m) || m.V != 1 || !gatewayIDRe.MatchString(m.GatewayID) || !nonceRe.MatchString(m.Nonce) {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	now := z.cfg.Now()
	exp := time.Unix(m.ExpiresAt, 0)
	// SECURITY: a short, future expiry bounds how long a captured registration could be replayed (CWE-294).
	if !exp.After(now) || exp.Sub(now) > rvMaxExpiry {
		rvErr(w, http.StatusBadRequest, "bad_expiry")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKey)
	sig, serr := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || serr != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize ||
		GatewayIDOf(pub) != m.GatewayID {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	host := z.cfg.Host
	if host == "" {
		host = strings.ToLower(r.Host)
	}
	// SECURITY: the signature names this rendezvous's host, so it is useless at another one (CWE-290).
	if !ed25519.Verify(ed25519.PublicKey(pub), RendezvousRegPayload(m.GatewayID, m.Nonce, m.ExpiresAt, host), sig) {
		z.cfg.Logf("reach rendezvous kind=register gateway=%s outcome=refused:signature", m.GatewayID)
		rvErr(w, http.StatusUnauthorized, "bad_signature")
		return
	}
	tb := make([]byte, 32)
	if _, err := rand.Read(tb); err != nil {
		rvErr(w, http.StatusServiceUnavailable, "busy")
		return
	}
	token := hex.EncodeToString(tb)
	z.mu.Lock()
	if _, seen := z.nonces[m.Nonce]; seen {
		z.mu.Unlock()
		rvErr(w, http.StatusConflict, "replay")
		return
	}
	old := z.gws[m.GatewayID]
	if old == nil && len(z.gws) >= z.cfg.MaxGateways {
		z.mu.Unlock()
		z.cfg.Logf("reach rendezvous kind=register gateway=%s outcome=refused:full", m.GatewayID)
		rvErr(w, http.StatusServiceUnavailable, "full")
		return
	}
	z.nonces[m.Nonce] = exp
	g := &rvGateway{token: token, expires: now.Add(rvTokenTTL), offers: make(chan rvOffer, rvOffersPerGW), poll: make(chan struct{})}
	if old != nil {
		// A new registration replaces the old one: its token stops working and its long poll ends.
		delete(z.tokens, old.token)
		close(old.poll)
		g.offers = old.offers
		g.pending = old.pending
	}
	z.gws[m.GatewayID] = g
	z.tokens[token] = m.GatewayID
	z.mu.Unlock()
	z.cfg.Logf("reach rendezvous kind=register gateway=%s outcome=ok", m.GatewayID)
	rvSend(w, http.StatusOK, map[string]any{"token": token, "expires_in": int(rvTokenTTL / time.Second),
		"poll_s": int(z.cfg.PollWait / time.Second)})
}

// gatewayOf returns the gateway id of the request's bearer token, or "".
//
// SECURITY: the token is 256 random bits, so a lookup cannot be guessed; the found entry is compared again in
// constant time (CWE-208).
func (z *Rendezvous) gatewayOf(r *http.Request) (string, *rvGateway) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(tok) != 64 {
		return "", nil
	}
	if _, err := hex.DecodeString(tok); err != nil {
		return "", nil
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	id := z.tokens[tok]
	g := z.gws[id]
	if g == nil || subtle.ConstantTimeCompare([]byte(g.token), []byte(tok)) != 1 {
		return "", nil
	}
	return id, g
}

func (z *Rendezvous) inbox(w http.ResponseWriter, r *http.Request) {
	id, g := z.gatewayOf(r)
	if g == nil {
		rvErr(w, http.StatusUnauthorized, "unknown_token")
		return
	}
	z.mu.Lock()
	// One long poll per gateway: a new one ends the old one (CWE-400).
	close(g.poll)
	g.poll = make(chan struct{})
	poll := g.poll
	z.mu.Unlock()
	t := time.NewTimer(z.cfg.PollWait)
	defer t.Stop()
	var out []rvOffer
	select {
	case o := <-g.offers:
		out = append(out, o)
	drain:
		for len(out) < rvOffersPerGW {
			select {
			case o := <-g.offers:
				out = append(out, o)
			default:
				break drain
			}
		}
	case <-t.C:
	case <-poll:
	case <-r.Context().Done():
		return
	}
	if len(out) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	z.cfg.Logf("reach rendezvous kind=inbox gateway=%s offers=%d", id, len(out))
	rvSend(w, http.StatusOK, map[string]any{"offers": out})
}

type rvAnswerReq struct {
	OfferID string          `json:"offer_id"`
	Answer  json.RawMessage `json:"answer"`
}

func (z *Rendezvous) answer(w http.ResponseWriter, r *http.Request) {
	id, g := z.gatewayOf(r)
	if g == nil {
		rvErr(w, http.StatusUnauthorized, "unknown_token")
		return
	}
	var m rvAnswerReq
	if !rvDecode(r, &m) || !connIDRe.MatchString(m.OfferID) || len(m.Answer) == 0 || len(m.Answer) > rvMaxAnswer ||
		m.Answer[0] != '{' {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	z.mu.Lock()
	p := z.pending[m.OfferID]
	z.mu.Unlock()
	// SECURITY: a gateway can answer only offers made to it (CWE-639).
	if p == nil || p.gateway != id {
		rvErr(w, http.StatusNotFound, "unknown_offer")
		return
	}
	select {
	case p.ch <- m.Answer:
		w.WriteHeader(http.StatusNoContent)
	default:
		rvErr(w, http.StatusConflict, "answered")
	}
}

type rvConnect struct {
	V         int      `json:"v"`
	GatewayID string   `json:"gateway_id"`
	Nonce     string   `json:"nonce"`
	Cands     []string `json:"cands"`
	// Phase 7 (turn.go), optional and omitted when unused, so dialers without TURN still work with older services.
	TurnCands []string `json:"turn_cands,omitempty"`
	TurnLend  bool     `json:"turn_lend,omitempty"`
}

// rvMaxSources bounds the connect-budget map (CWE-770).
const rvMaxSources = 10000

// rvSourceKey is the key a connect budget counts against: an IPv4 address itself, an IPv6 address's /64 (as the
// /64's first address). Security: one subscriber's 2^64 addresses are one source (ADR-053 rule 2, CWE-770).
func rvSourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a
	}
	if p, err := a.Prefix(64); err == nil {
		return p.Addr()
	}
	return a
}

// rvBudget is one source's connect budget: the accepted connects inside the last minute, and when the source last
// asked at all (accepted or refused), which orders eviction so a refused but still-active source is not the first
// to lose its state (ADR-053).
type rvBudget struct {
	ts   []time.Time
	seen time.Time
}

// rvLastUse is a source's last request time in Unix nanoseconds.
func rvLastUse(b *rvBudget) float64 { return float64(b.seen.UnixNano()) }

// rvEvictOldest removes the least recently used eighth (at least one) of a full budget map; never all of it
// (ADR-053). This package cannot import the gateway's evictOldest, so it keeps its own copy. Caller holds z.mu.
func rvEvictOldest(m map[netip.Addr]*rvBudget) {
	n := max(len(m)/8, 1)
	ages := make([]float64, 0, len(m))
	for _, b := range m {
		ages = append(ages, rvLastUse(b))
	}
	if len(ages) == 0 {
		return
	}
	sort.Float64s(ages)
	cutoff, removed := ages[n-1], 0
	for k, b := range m {
		if removed < n && rvLastUse(b) <= cutoff {
			delete(m, k)
			removed++
		}
	}
}

// allowConnect is the per-source budget for connect requests (sliding minute).
func (z *Rendezvous) allowConnect(src netip.Addr) bool {
	now := z.cfg.Now()
	z.mu.Lock()
	defer z.mu.Unlock()
	// SECURITY (ADR-053, P7-S3 Go side, CWE-770, NIST SC-5): an IPv6 /64 counts as one source, and a full map is
	// never cleared. The old reset at 10,000 sources let one client with fresh addresses wipe every budget at once.
	// Now sources whose last request is over a minute old go first, then the least recently used eighth.
	src = rvSourceKey(src)
	if _, known := z.rate[src]; !known && len(z.rate) >= rvMaxSources {
		for k, b := range z.rate {
			if now.Sub(b.seen) >= time.Minute {
				delete(z.rate, k)
			}
		}
		if len(z.rate) >= rvMaxSources {
			rvEvictOldest(z.rate)
		}
	}
	b := z.rate[src]
	if b == nil {
		b = &rvBudget{}
		z.rate[src] = b
	}
	b.seen = now
	keep := b.ts[:0]
	for _, t := range b.ts {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= z.cfg.ConnectPerMin {
		b.ts = keep
		return false
	}
	b.ts = append(keep, now)
	return true
}

func (z *Rendezvous) connect(w http.ResponseWriter, r *http.Request) {
	srcAP, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	src := srcAP.Addr().Unmap()
	if !z.allowConnect(src) {
		rvErr(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var m rvConnect
	if !rvDecode(r, &m) || m.V != 1 || !gatewayIDRe.MatchString(m.GatewayID) || !nonceRe.MatchString(m.Nonce) {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	cands, err := parseCands(m.Cands, z.cfg.AllowLoopback)
	if err != nil {
		rvErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	// SECURITY: the same rule as the relay: only the dialer's own source address, or private ones (R4, CWE-406).
	var kept []string
	for _, ap := range cands {
		if ap.Addr().Unmap() == src || isHostCand(ap.Addr()) && !ap.Addr().IsLoopback() {
			kept = append(kept, ap.String())
		}
	}
	if len(kept) == 0 {
		z.cfg.Logf("reach rendezvous kind=connect gateway=%s outcome=refused:candidates", m.GatewayID)
		rvErr(w, http.StatusBadRequest, "bad_candidates")
		return
	}
	// SECURITY: phase 7 TURN candidates pass only the TURN rules (at most 2, canonical, public: R4, CWE-406).
	if _, ok := keepTurnCands(m.TurnCands, nil, z.cfg.AllowLoopback); !ok {
		z.cfg.Logf("reach rendezvous kind=connect gateway=%s outcome=refused:turn_candidates", m.GatewayID)
		rvErr(w, http.StatusBadRequest, "bad_candidates")
		return
	}
	ob := make([]byte, 16)
	if _, err := rand.Read(ob); err != nil {
		rvErr(w, http.StatusServiceUnavailable, "busy")
		return
	}
	oid := hex.EncodeToString(ob)
	p := &rvPending{gateway: m.GatewayID, ch: make(chan json.RawMessage, 1)}
	z.mu.Lock()
	g := z.gws[m.GatewayID]
	if g == nil || g.pending >= rvOffersPerGW {
		z.mu.Unlock()
		z.cfg.Logf("reach rendezvous kind=connect gateway=%s outcome=refused:no_gateway_or_busy", m.GatewayID)
		rvErr(w, http.StatusNotFound, "no_gateway")
		return
	}
	g.pending++
	z.pending[oid] = p
	z.mu.Unlock()
	defer func() {
		z.mu.Lock()
		delete(z.pending, oid)
		if g.pending > 0 {
			g.pending--
		}
		z.mu.Unlock()
	}()
	select {
	case g.offers <- rvOffer{ID: oid, Nonce: m.Nonce, Cands: kept, TurnCands: m.TurnCands, TurnLend: m.TurnLend}:
	default:
		rvErr(w, http.StatusServiceUnavailable, "busy")
		return
	}
	t := time.NewTimer(z.cfg.AnswerWait)
	defer t.Stop()
	select {
	case a := <-p.ch:
		z.cfg.Logf("reach rendezvous kind=connect gateway=%s outcome=ok", m.GatewayID)
		rvSend(w, http.StatusOK, map[string]json.RawMessage{"answer": a})
	case <-t.C:
		z.cfg.Logf("reach rendezvous kind=connect gateway=%s outcome=failed:timeout", m.GatewayID)
		rvErr(w, http.StatusGatewayTimeout, "timeout")
	case <-r.Context().Done():
	}
}

// ---- the client side (both agents) --------------------------------------------------------------------------------

// RendezvousEndpoint is one rendezvous service.
type RendezvousEndpoint struct {
	Base string // https://host[:port], no trailing slash
	Host string // the host[:port] registrations sign, lower case, as the URL names it
}

// ParseRendezvousURL checks a rendezvous URL: https only, no user info, query or fragment, root path, not a relay
// name, and (unless allowPrivate) not a private address literal.
func ParseRendezvousURL(raw string, allowPrivate bool) (RendezvousEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.Hostname() == "" || len(raw) > 512 {
		return RendezvousEndpoint{}, errors.New("reach: bad rendezvous URL")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ReachSuffix) {
		return RendezvousEndpoint{}, errors.New("reach: a rendezvous cannot be a relay name")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return RendezvousEndpoint{}, errors.New("reach: bad rendezvous port")
		}
	}
	if a, err := netip.ParseAddr(host); err == nil && !AddrAllowed(a, allowPrivate) {
		return RendezvousEndpoint{}, errors.New("reach: rendezvous address not allowed")
	}
	h := strings.ToLower(u.Host)
	return RendezvousEndpoint{Base: "https://" + h, Host: h}, nil
}

// rvClient is the HTTPS client for rendezvous calls: verified TLS 1.2+, no redirects, bounded answers.
//
// Security: serverControl judges the address of every connection; with publicOnly (a service that an advert names) only
// public ones are reached (CWE-918, CWE-367).
func rvClient(roots *x509.CertPool, timeout time.Duration, publicOnly bool) *http.Client {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: serverControl(publicOnly)}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: nd.DialContext,
		Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 2}
	return &http.Client{Transport: tr, Timeout: timeout,
		// SECURITY: a redirect could send the token elsewhere (CWE-601); it is never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// rvCall sends one request and decodes a JSON answer of at most 8 KiB into out (when out is not nil).
func rvCall(ctx context.Context, c *http.Client, method, u, token string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", "p2preach/rendezvous")
	res, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err != nil || len(b) > 8192 {
		return res.StatusCode, errors.New("reach: rendezvous answer too large")
	}
	if out != nil && res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(b, out); err != nil {
			return res.StatusCode, errors.New("reach: bad rendezvous answer")
		}
	}
	return res.StatusCode, nil
}

// runRendezvous keeps the gateway registered at rendezvous number n (1-based, for logs) and answers its offers with ps until ctx ends.
func runRendezvous(ctx context.Context, cfg TunnelConfig, n int, ep RendezvousEndpoint, ps *punchServer) {
	client := rvClient(cfg.RootCAs, rvPollWait+15*time.Second, false) // the gateway operator's own list
	pub := cfg.Key.Public().(ed25519.PublicKey)
	gid := GatewayIDOf(pub)
	backoff := time.Second
	for ctx.Err() == nil {
		token, err := rvRegisterOnce(ctx, client, ep, cfg.Key, gid)
		if err != nil {
			// SECURITY: the rendezvous is named by its position, never its host or address (CWE-532).
			cfg.Logf("reach rendezvous kind=register n=%d outcome=failed retry_s=%d", n, int(backoff/time.Second))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		cfg.Logf("reach rendezvous kind=register n=%d outcome=ok gateway=%s", n, gid)
		renew := time.Now().Add(rvTokenTTL - time.Minute)
		for ctx.Err() == nil && time.Now().Before(renew) {
			var in struct {
				Offers []rvOffer `json:"offers"`
			}
			st, err := rvCall(ctx, client, http.MethodGet, ep.Base+"/v1/reach/inbox", token, nil, &in)
			if err != nil || st == http.StatusUnauthorized || (st != http.StatusOK && st != http.StatusNoContent) {
				break // register again
			}
			for i, o := range in.Offers {
				if i >= rvOffersPerGW {
					break
				}
				go rvAnswerOffer(ctx, client, ep, token, cfg, ps, o)
			}
		}
	}
}

// rvRegisterOnce signs and sends one registration; it returns the session token.
func rvRegisterOnce(ctx context.Context, c *http.Client, ep RendezvousEndpoint, key ed25519.PrivateKey, gid string) (string, error) {
	nb := make([]byte, 32)
	if _, err := rand.Read(nb); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nb)
	exp := time.Now().Add(60 * time.Second).Unix()
	sig := ed25519.Sign(key, RendezvousRegPayload(gid, nonce, exp, ep.Host))
	var out struct {
		Token string `json:"token"`
	}
	st, err := rvCall(ctx, c, http.MethodPost, ep.Base+"/v1/reach/register", "",
		rvRegister{V: 1, GatewayID: gid, PublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Nonce: nonce, ExpiresAt: exp, Sig: base64.StdEncoding.EncodeToString(sig)}, &out)
	if err != nil {
		return "", err
	}
	if st != http.StatusOK || len(out.Token) != 64 {
		return "", fmt.Errorf("reach: rendezvous refused registration (%d)", st)
	}
	if _, err := hex.DecodeString(out.Token); err != nil {
		return "", errors.New("reach: bad rendezvous token")
	}
	return out.Token, nil
}

// rvAnswerOffer answers one offer the same way as a punch request from a relay, then posts the signed answer.
func rvAnswerOffer(ctx context.Context, c *http.Client, ep RendezvousEndpoint, token string, cfg TunnelConfig, ps *punchServer, o rvOffer) {
	stun := append([]string{}, cfg.STUN...)
	if cfg.RelayAddr != "" {
		stun = append(stun, cfg.RelayAddr)
	}
	a, ok := ps.answer(ctx, controlMsg{T: "punch", ID: o.ID, Nonce: o.Nonce, Cands: o.Cands, TurnCands: o.TurnCands,
		TurnLend: o.TurnLend}, stun)
	if !ok {
		return
	}
	a.T, a.ID = "", ""
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = rvCall(actx, c, http.MethodPost, ep.Base+"/v1/reach/answer", token, map[string]any{"offer_id": o.ID, "answer": a}, nil)
}

// signalRendezvous sends the dialer's offer through one rendezvous and returns the gateway's answer.
func (d *Dialer) signalRendezvous(ctx context.Context, ep RendezvousEndpoint, id string, offer controlMsg) (controlMsg, error) {
	c := rvClient(d.RootCAs, punchTimeout, d.PublicOnly)
	var out struct {
		Answer controlMsg `json:"answer"`
	}
	st, err := rvCall(ctx, c, http.MethodPost, ep.Base+"/v1/reach/connect", "",
		rvConnect{V: 1, GatewayID: id, Nonce: offer.Nonce, Cands: offer.Cands, TurnCands: offer.TurnCands,
			TurnLend: offer.TurnLend}, &out)
	if err != nil {
		return controlMsg{}, err
	}
	if st != http.StatusOK {
		return controlMsg{}, fmt.Errorf("reach: rendezvous refused the connect (%d)", st)
	}
	out.Answer.T = "answer" // checkAnswer verifies every field; the type is the only one the rendezvous does not carry
	return out.Answer, nil
}
