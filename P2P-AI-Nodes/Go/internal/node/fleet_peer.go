package node

// fleet_peer.go -- one of the person's machines as a carrier of its own fleet log, with no gateway (SHP-N1 "whoever
// carries the log (gateway, relay, LAN)", docs/features/fleet-membership-log.md section 2.5).
//
// Purpose: `p2pnode --fleet-op serve` answers the same two calls as the gateway carrier, from this machine's keeper
// file, on a LOOPBACK address only:
//
//	GET  /v1/fleet/log[?removes=1]  -> {"object":"fleet.log","fleet_id":...,"ops":[...]}
//	POST /v1/fleet/log {"ops":[...]} -> {"object":"fleet.result","results":[{index,hash,status,reason}],"added":n}
//
// Another machine of the same person reaches that loopback port through the existing reach port forward (SHP-N15:
// `p2preach serve --port-forward-ports PORT` here, `p2preach forward` there; mutual TLS 1.3 with both devices' keys,
// over a relay or a punched path) and runs the ordinary `p2pnode --fleet-op sync --fleet-gateway
// http://127.0.0.1:LOCALPORT`. Nothing new listens on the network, and no gateway takes part.
//
// Inputs / trust boundaries: every request is untrusted (any local process can connect to a loopback port, and the
// forward carries whoever the reach key list lets in). A shared token (the same owner-only file on both machines)
// keeps other local users from reading who is in the fleet. The token gives no power over the log: an op is stored
// only when internal/fleet verifies it (fleet.Keeper.Take), exactly as for a gateway's answer, so a caller with the
// token can add nothing that a member did not sign and can remove nothing from the file.
// Outputs: the keeper file; JSON of public values; audit lines of fixed words, ids and counts.
//
// Security controls: CWE-668 (loopback listener only, checked before listening), CWE-306 / CWE-208 (bearer token,
// constant-time compare), CWE-20 (fixed routes, one fixed query, strict JSON, unknown fields refused), CWE-400 /
// CWE-770 (body, header, batch and time bounds, a cap on requests in flight), CWE-345 / CWE-347 (verify before store),
// CWE-346 / CWE-350 (the Host header must be a loopback literal, so a web page cannot reach it by DNS rebinding),
// CWE-117 / CWE-532 (fixed words; the token is never logged).
//
// Dependencies: Go standard library and internal/fleet.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// FleetAuditOffer is the audit word for a POST to this machine's own carrier that was refused: word=<fleet.Refused*>.
const FleetAuditOffer = "offer_refused"

const (
	fleetPeerBodyLimit = 256 << 10 // fleet.MaxBatch ops of ~500 bytes each, the gateway's own limit
	fleetPeerInFlight  = 8
)

// FleetPeer is the loopback carrier. Make it with NewFleetPeer.
type FleetPeer struct {
	k     *fleet.Keeper
	token [sha256.Size]byte
	audit func(string)
	slots chan struct{}
	now   func() time.Time
}

// NewFleetPeer returns the carrier for k. token is the shared secret callers present as "Authorization: Bearer";
// it has the API key's form (16 to 4096 visible characters). audit may be nil.
func NewFleetPeer(k *fleet.Keeper, token string, audit func(string)) (*FleetPeer, error) {
	if k == nil {
		return nil, errors.New("no fleet log keeper")
	}
	if _, err := checkFleetAPIKey(token); err != nil {
		return nil, err
	}
	return &FleetPeer{k: k, token: sha256.Sum256([]byte(token)), audit: audit, slots: make(chan struct{}, fleetPeerInFlight), now: time.Now}, nil
}

// FleetPeerListen opens the listener for addr, which must be a loopback IP literal with a port.
//
// Security: CWE-668; a name, a wildcard or any routable address is refused before anything listens.
func FleetPeerListen(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return nil, errors.New("the fleet listener must be a loopback address such as 127.0.0.1:7946")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, errors.New("cannot listen on that loopback address")
	}
	return ln, nil
}

// Server returns an http.Server for p with every timeout and size bound set (CWE-400).
func (p *FleetPeer) Server() *http.Server {
	return &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

func fleetPeerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fleetPeerRefuse(w http.ResponseWriter, status int, code string) {
	fleetPeerJSON(w, status, map[string]any{"error": map[string]any{"code": code}})
}

// ServeHTTP answers the two fleet calls; everything else is refused with a fixed code.
func (p *FleetPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// SECURITY: CWE-350; only a loopback literal as Host, so a browser tricked by DNS rebinding is refused.
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		fleetPeerRefuse(w, 403, "forbidden")
		return
	}
	if !p.authorized(r.Header.Get("Authorization")) {
		fleetPeerRefuse(w, 401, "unauthorized")
		return
	}
	if r.URL.Path != fleetRoute {
		fleetPeerRefuse(w, 404, "not_found")
		return
	}
	select { // SECURITY: CWE-770; bounded work in flight
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		fleetPeerRefuse(w, 503, "busy")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p.get(w, r)
	case http.MethodPost:
		p.post(w, r)
	default:
		fleetPeerRefuse(w, 405, "method_not_allowed")
	}
}

// authorized compares the header with "Bearer <token>".
//
// Security: CWE-208; both sides are SHA-256 hashed first, so the compare is constant time whatever the lengths.
func (p *FleetPeer) authorized(header string) bool {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return false
	}
	got := sha256.Sum256([]byte(header[len(prefix):]))
	return subtle.ConstantTimeCompare(got[:], p.token[:]) == 1
}

func (p *FleetPeer) get(w http.ResponseWriter, r *http.Request) {
	// SECURITY: CWE-20; the only query is removes=1, as on the gateway.
	q := r.URL.Query()
	if len(q) > 1 || (len(q) == 1 && !q.Has("removes")) || len(q["removes"]) > 1 || (q.Has("removes") && q.Get("removes") != "1") {
		fleetPeerRefuse(w, 400, "invalid_request")
		return
	}
	l, err := p.k.Load(p.now())
	if err != nil {
		fleetPeerRefuse(w, 503, "unavailable") // SECURITY: a file that does not verify is never served (CWE-636)
		return
	}
	ops := l.Ops()
	if q.Has("removes") {
		ops = l.RemovalOps()
	}
	fleetPeerJSON(w, 200, map[string]any{"object": "fleet.log", "fleet_id": l.ID(), "ops": ops})
}

func (p *FleetPeer) post(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) != 0 {
		fleetPeerRefuse(w, 400, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, fleetPeerBodyLimit) // SECURITY: CWE-770
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // SECURITY: CWE-20
	var body struct {
		Ops []fleet.Op `json:"ops"`
	}
	if err := dec.Decode(&body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fleetPeerRefuse(w, 413, "too_large")
			return
		}
		fleetPeerRefuse(w, 400, "invalid_request")
		return
	}
	if _, err := dec.Token(); err != io.EOF || len(body.Ops) == 0 || len(body.Ops) > fleet.MaxBatch {
		fleetPeerRefuse(w, 400, "invalid_request")
		return
	}
	now := p.now()
	before, err := p.k.Load(now)
	if err != nil {
		fleetPeerRefuse(w, 503, "unavailable")
		return
	}
	// SECURITY: the same door as a gateway's answer: removals first, the rest all or nothing, every op verified.
	t, after, err := p.k.Take(body.Ops, now)
	if err != nil {
		fleetPeerRefuse(w, 503, "unavailable")
		return
	}
	outs := make([]fleet.Outcome, len(body.Ops))
	for i, o := range body.Ops {
		h := o.Hash()
		switch {
		case before.Has(h):
			outs[i] = fleet.Outcome{Index: i, Hash: h, Status: fleet.Duplicate}
		case after.Has(h):
			outs[i] = fleet.Outcome{Index: i, Hash: h, Status: fleet.Accepted}
		case t.Refused != "":
			outs[i] = fleet.Outcome{Index: i, Status: "rejected", Reason: t.Refused}
		default:
			outs[i] = fleet.Outcome{Index: i, Status: "rejected", Reason: "full"}
		}
	}
	if p.audit != nil {
		for _, d := range t.Removed {
			p.audit("fleet audit: fleet=" + fleetShortID(after.ID()) + " " + FleetAuditRemoved + " device=" + d)
		}
		if t.Refused != "" {
			p.audit("fleet audit: fleet=" + fleetShortID(after.ID()) + " " + FleetAuditOffer + " word=" + t.Refused)
		}
	}
	fleetPeerJSON(w, 200, map[string]any{"object": "fleet.result", "results": outs, "added": t.Added})
}
