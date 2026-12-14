package gateway

// embodied_body.go -- "one owner, one body" relay (row ENW-9 of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page
// docs/features/embodied-body.md). Part of GATEWAY_EMBODIED_HANDS=on.
//
//	node of the body: POST /v1/embodied/body/signals     {cert: {text, sig}, signal: {text, sig}}
//	node of the body: POST /v1/embodied/hands/{hp}/signals {ts, sig, owner}   pull this node's signals of one owner's
//	                  body (proof of node key)
//
// A person's nodes share an owner-signed cert listing their node keys (embodiedbody). A node sends an event signed
// with its node key; the gateway checks the cert, the sender's membership and signature, freshness and the nonce, then
// queues the signal for every OTHER node of the cert. A node pulls only after proving it holds its node key, and gets
// only signals of bodies that list it. Each receiver re-verifies everything locally and applies its own rules; the
// gateway holds no rules and keeps nothing on disk. Queues are per (node, body owner), so a stranger who signs a
// cert of their own that lists someone's node cannot push that owner's signals out of the queue.
//
// Security controls: never public (receivers must be in an owner-signed cert; no listing route; NIST AC-3);
// Ed25519 over canonical text for certs, signals and pull proofs (CWE-347); 60 s freshness and nonce de-duplication
// (CWE-294); event words and hex only (CWE-20, CWE-359); bounded queues: 32 signals per node for 10 minutes, 4,096
// nodes, 60 sends per key per minute (CWE-400, CWE-770); audit lines carry key ids and counts, never event words
// (NIST AU-3, CWE-532).
//
// Dependencies: Go standard library; node module package embodiedbody.

import (
	"log"
	"net/http"
	"regexp"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
)

const (
	bodyQueueNode  = 32
	bodyQueueTTL   = 10 * time.Minute
	bodyMaxNodes   = 4096
	bodyOwnersNode = 16
	bodySendPerMin = 60
)

var handsSignalsRe = regexp.MustCompile(`^/v1/embodied/hands/(hp_[0-9a-f]{16})/signals$`)

type bodyQueued struct {
	Cert, Signal embodiedbody.Signed
	At           time.Time
}

// bodyRelay is guarded by embodiedHands.mu.
type bodyRelay struct {
	queue  map[string][]bodyQueued // receiving node key + "|" + body owner -> signals
	owners map[string]int          // receiving node key -> number of owner queues
	nonces map[string]time.Time
	sends  map[string][]time.Time
}

func (h *embodiedHands) bodyLocked() *bodyRelay {
	if h.body == nil {
		h.body = &bodyRelay{queue: map[string][]bodyQueued{}, owners: map[string]int{}, nonces: map[string]time.Time{}, sends: map[string][]time.Time{}}
	}
	return h.body
}

func signedFrom(v any) (embodiedbody.Signed, bool) {
	m, isMap := v.(Map)
	if !isMap || len(m) != 2 {
		return embodiedbody.Signed{}, false
	}
	t, ok1 := m["text"].(string)
	s, ok2 := m["sig"].(string)
	return embodiedbody.Signed{Text: t, Sig: s}, ok1 && ok2
}

// handsBodyRoute serves the two body routes. done=false means the path is not one of them.
func (g *Gateway) handsBodyRoute(w http.ResponseWriter, r *http.Request, k *APIKey, p, m string) (*apiErr, bool) {
	if p == "/v1/embodied/body/signals" {
		if m != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed"), true
		}
		return g.bodySend(w, r, k), true
	}
	if sm := handsSignalsRe.FindStringSubmatch(p); sm != nil {
		if m != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed"), true
		}
		return g.bodyPull(w, r, k, sm[1]), true
	}
	return nil, false
}

func (g *Gateway) bodySend(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	body, e := g.readBodyLimit(w, r, 8<<10)
	if e != nil {
		return e
	}
	cs, ok1 := signedFrom(body["cert"])
	ss, ok2 := signedFrom(body["signal"])
	if len(body) != 2 || !ok1 || !ok2 {
		return newErr(400, "body must be {cert: {text, sig}, signal: {text, sig}}", "invalid_request")
	}
	h := g.hands
	now := h.now()
	// SECURITY: owner-signed membership and the sender's own signature, both checked here (CWE-347, AC-3).
	cert, err := embodiedbody.ParseCert(cs, now)
	if err != nil {
		return newErr(400, "the body cert is malformed, expired or wrongly signed", "bad_cert")
	}
	sg, err := embodiedbody.VerifySignal(cert, ss, now)
	if err != nil {
		return newErr(400, "the signal is malformed, stale, from outside the body or wrongly signed", "bad_signal")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bodyLocked()
	// Rate limit per key (CWE-770).
	var recent []time.Time
	for _, t := range b.sends[k.ID] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= bodySendPerMin {
		return newErr(429, "at most 60 body signals per key per minute", "rate_limit_exceeded")
	}
	b.sends[k.ID] = append(recent, now)
	// SECURITY: each nonce once (replay inside the freshness window, CWE-294).
	for n, t := range b.nonces {
		if now.Sub(t) > 2*embodiedbody.Fresh {
			delete(b.nonces, n)
		}
	}
	if _, seen := b.nonces[sg.From+sg.Nonce]; seen {
		return newErr(409, "this signal was already relayed", "duplicate")
	}
	b.nonces[sg.From+sg.Nonce] = now
	n := 0
	for _, node := range cert.Nodes {
		if node == sg.From {
			continue
		}
		qk := node + "|" + cert.Owner
		q, has := b.queue[qk]
		if !has && (len(b.queue) >= bodyMaxNodes || b.owners[node] >= bodyOwnersNode) {
			continue // bounded; the node will miss this signal rather than grow memory (CWE-770)
		}
		if !has {
			b.owners[node]++
		}
		var keep []bodyQueued
		for _, x := range q {
			if now.Sub(x.At) < bodyQueueTTL {
				keep = append(keep, x)
			}
		}
		keep = append(keep, bodyQueued{Cert: cs, Signal: ss, At: now})
		if len(keep) > bodyQueueNode {
			keep = keep[len(keep)-bodyQueueNode:]
		}
		b.queue[qk] = keep
		n++
	}
	log.Printf("embodied body: key %s relayed a signal to %d nodes", k.ID, n)
	return ok(w, Map{"queued_for": n})
}

func (g *Gateway) bodyPull(w http.ResponseWriter, r *http.Request, k *APIKey, hp string) *apiErr {
	body, e := g.readBodyLimit(w, r, 1<<10)
	if e != nil {
		return e
	}
	ts, okTS := body["ts"].(float64)
	sig, _ := body["sig"].(string)
	owner, _ := body["owner"].(string)
	if len(body) != 3 || !okTS || ts != float64(int64(ts)) || !commonsHex64Re.MatchString(owner) {
		return newErr(400, "body must be {ts, sig, owner}", "invalid_request")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	p, e := g.handsOwnedLocked(k, hp)
	if e != nil {
		return e
	}
	now := h.now()
	// SECURITY: proof of the node key, so advertising someone else's node key reveals nothing (CWE-287, CWE-359).
	if embodiedbody.VerifyPull(p.Advert.NodeKey, hp, int64(ts), sig, now) != nil {
		return newErr(401, "the pull proof does not verify with this provider's node key", "bad_proof")
	}
	p.LastPoll = now
	b := h.bodyLocked()
	out := []Map{}
	qk := p.Advert.NodeKey + "|" + owner
	for _, x := range b.queue[qk] {
		if now.Sub(x.At) < bodyQueueTTL {
			out = append(out, Map{"cert": Map{"text": x.Cert.Text, "sig": x.Cert.Sig}, "signal": Map{"text": x.Signal.Text, "sig": x.Signal.Sig}})
		}
	}
	if _, has := b.queue[qk]; has {
		delete(b.queue, qk)
		if b.owners[p.Advert.NodeKey]--; b.owners[p.Advert.NodeKey] <= 0 {
			delete(b.owners, p.Advert.NodeKey)
		}
	}
	return ok(w, Map{"object": "list", "data": out})
}
