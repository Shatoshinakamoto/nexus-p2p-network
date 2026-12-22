package gateway

// embodied_body.go -- "one owner, one body" relay (rows ENW-9 and ENW-26 of docs/roadmap/EMBODIED-NETWORK-PLAN.md;
// feature page docs/features/embodied-body.md). Part of GATEWAY_EMBODIED_HANDS=on.
//
//	node of a body:   POST /v1/embodied/body/signals       {cert: {text, sig}, signal: {text, sig}}
//	node of a body:   POST /v1/embodied/body/pull          {node, owners, ts, sig}   this node's signals of these bodies
//	                  (proof of the node key; for a machine that offers no remote hands)
//	hands provider:   POST /v1/embodied/hands/{hp}/signals {ts, sig, owner}   the same for a registered provider
//
// A person's nodes share a cert that lists their node keys (embodiedbody): one long-lived cert signed offline by an owner
// key, or short-lived ones that every machine signs itself from the person's signed device list. A node sends an event
// signed with its node key; the gateway checks the cert, the sender's membership and signature, freshness and the nonce,
// then queues the signal for every OTHER node of the cert. A node pulls only after proving it holds its node key, and
// gets only signals of bodies that list it. Each receiver re-verifies everything locally and applies its own rules; the
// gateway holds no rules, does not know the device list and keeps nothing on disk.
//
// Anyone can sign a cert that lists someone else's node, and the gateway cannot tell which body is the node's own. The
// node can: every pull names the bodies it wants. The gateway remembers that for as long as it keeps signals, and until
// then nobody else's signals take a place in the queues of that node.
//
// Security controls: never public (receivers must be in a signed cert; no listing route; NIST AC-3); Ed25519 over
// canonical text for certs, signals and pull proofs (CWE-347); a pull proof is bound to the API key of the call
// (CWE-346); 60 s freshness and nonce de-duplication (CWE-294); event words and hex only (CWE-20, CWE-359); every table
// is bounded, per key and in all, and everything in it runs out (CWE-400, CWE-459, CWE-770); the answer to a sender says
// nothing about the receiving node (CWE-203); audit lines carry key ids and counts, never event words (NIST AU-3,
// CWE-532).
//
// Dependencies: Go standard library; node module package embodiedbody.

import (
	"log"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
)

const (
	bodyQueueTTL   = embodiedbody.QueueLife // how long a signal waits and how long a pull counts as "listening"
	bodyQueueNode  = 32                     // signals one queue keeps, the newest
	bodyMaxQueues  = 8192                   // queues in all
	bodyOwnersNode = 16                     // queues for one node that does not listen
	bodyKeyPairs   = 512                    // different queues one API key may send to within bodyQueueTTL
	bodyKeyAsks    = 512                    // bodies that the nodes of one API key may listen to, counted per node
	bodyMaxAsks    = 32768                  // the same for all keys together
	bodySendPerMin = 60
	bodyPullMax    = 128 // signals in one answer, about 260 KB: a node reads at most 1 MiB
)

var handsSignalsRe = regexp.MustCompile(`^/v1/embodied/hands/(hp_[0-9a-f]{16})/signals$`)

type bodyQueued struct {
	Cert, Signal embodiedbody.Signed
	At           time.Time
}

// bodyPair names a queue: the receiving node's key and the key of the body's owner.
type bodyPair struct{ node, owner string }

// bodyListener is a node that proved its key in a pull within the last bodyQueueTTL.
type bodyListener struct {
	key    string               // id of the API key of its latest pull
	owners map[string]time.Time // body it asked for -> until when that counts
}

// bodyRelay is guarded by embodiedHands.mu. Everything in it has an end (sweepLocked).
type bodyRelay struct {
	queue   map[bodyPair][]bodyQueued
	waiting map[string]int                    // receiving node key -> number of its queues
	listen  map[string]*bodyListener          // receiving node key -> what it asked for
	pairs   map[string]map[bodyPair]time.Time // API key id -> the queues it sent to and when last
	nonces  map[string]time.Time
	sends   map[string][]time.Time
	swept   time.Time
}

// bodyLocked returns the relay without what has run out at time now.
func (h *embodiedHands) bodyLocked(now time.Time) *bodyRelay {
	if h.body == nil {
		h.body = &bodyRelay{queue: map[bodyPair][]bodyQueued{}, waiting: map[string]int{}, listen: map[string]*bodyListener{},
			pairs: map[string]map[bodyPair]time.Time{}, nonces: map[string]time.Time{}, sends: map[string][]time.Time{}}
	}
	h.body.sweepLocked(now)
	return h.body
}

// sweepLocked removes everything that has run out: signals nobody fetched in time, what nodes listened to, and the
// senders' counts. It looks at most once a second, so many calls cost no more than one.
//
// Security: without it a queue that nobody fetched stayed until the gateway restarted; a few thousand of them, which one
// API key could make in minutes, ended the relay for everyone (CWE-459, CWE-770).
func (b *bodyRelay) sweepLocked(now time.Time) {
	if d := now.Sub(b.swept); d >= 0 && d < time.Second {
		return
	}
	b.swept = now
	for p, q := range b.queue {
		q = slices.DeleteFunc(q, func(x bodyQueued) bool { return now.Sub(x.At) >= bodyQueueTTL })
		if len(q) == 0 {
			b.dropLocked(p)
		} else {
			b.queue[p] = q
		}
	}
	for node, l := range b.listen {
		for o, until := range l.owners {
			if !now.Before(until) {
				delete(l.owners, o)
			}
		}
		if len(l.owners) == 0 {
			delete(b.listen, node)
		}
	}
	for key, sent := range b.pairs {
		for p, t := range sent {
			if now.Sub(t) >= bodyQueueTTL {
				delete(sent, p)
			}
		}
		if len(sent) == 0 {
			delete(b.pairs, key)
		}
	}
	for n, t := range b.nonces {
		if now.Sub(t) > 2*embodiedbody.Fresh {
			delete(b.nonces, n)
		}
	}
	for key, t := range b.sends {
		if now.Sub(t[len(t)-1]) >= time.Minute {
			delete(b.sends, key)
		}
	}
}

// dropLocked removes a queue.
func (b *bodyRelay) dropLocked(p bodyPair) {
	delete(b.queue, p)
	if b.waiting[p.node]--; b.waiting[p.node] <= 0 {
		delete(b.waiting, p.node)
	}
}

// addressLocked counts the queues an API key sends to and reports whether it stays within bodyKeyPairs.
//
// Security: the count is about what the key sent, whether or not the relay kept it, so reaching the limit tells a
// stranger nothing about a node (CWE-203).
func (b *bodyRelay) addressLocked(key string, to []bodyPair, now time.Time) bool {
	sent, more := b.pairs[key], 0
	for _, p := range to {
		if _, has := sent[p]; !has {
			more++
		}
	}
	if len(sent)+more > bodyKeyPairs {
		return false
	}
	if sent == nil {
		sent = map[bodyPair]time.Time{}
		b.pairs[key] = sent
	}
	for _, p := range to {
		sent[p] = now
	}
	return true
}

// putLocked keeps a signal for one node and reports whether it did.
//
// Security: a node that listens says itself which bodies may use its queues, so a signal of any other body is dropped
// and takes no place (NIST AC-3, CWE-770). For a node that has not pulled lately the gateway cannot tell its own body
// from a stranger's; it keeps the first bodyOwnersNode of them.
func (b *bodyRelay) putLocked(p bodyPair, x bodyQueued) bool {
	listens, asked := false, false
	if l := b.listen[p.node]; l != nil {
		for o, until := range l.owners {
			if x.At.Before(until) {
				listens, asked = true, asked || o == p.owner
			}
		}
	}
	if listens && !asked {
		return false
	}
	q, has := b.queue[p]
	if !has {
		if len(b.queue) >= bodyMaxQueues || (!listens && b.waiting[p.node] >= bodyOwnersNode) {
			return false // bounded: the node misses this signal rather than the gateway growing (CWE-770)
		}
		b.waiting[p.node]++
	}
	if q = append(q, x); len(q) > bodyQueueNode {
		q = q[len(q)-bodyQueueNode:]
	}
	b.queue[p] = q
	return true
}

// listenLocked remembers which bodies a node asked for. The caller has checked the node's pull proof. When there is no
// room for the whole list the node counts as one that does not listen, as before its first pull: with a part of the list
// the relay would drop signals the node wants.
func (b *bodyRelay) listenLocked(key, node string, owners []string, now time.Time) {
	l := b.listen[node]
	if l == nil {
		l = &bodyListener{owners: map[string]time.Time{}}
	}
	mine := len(l.owners)
	for _, o := range owners {
		if _, has := l.owners[o]; !has {
			mine++
		}
	}
	if mine > len(l.owners) || l.key != key {
		ofKey, all := mine, mine
		for n, x := range b.listen {
			if n == node {
				continue
			}
			if all += len(x.owners); x.key == key {
				ofKey += len(x.owners)
			}
		}
		if ofKey > bodyKeyAsks || all > bodyMaxAsks {
			delete(b.listen, node)
			return
		}
	}
	for _, o := range owners {
		l.owners[o] = now.Add(bodyQueueTTL)
	}
	l.key = key
	b.listen[node] = l
}

// takeLocked hands out a node's waiting signals of the given bodies, at most bodyPullMax, oldest first within a body. more
// reports whether some are left.
func (b *bodyRelay) takeLocked(node string, owners []string) (out []Map, more bool) {
	out = []Map{}
	for _, o := range owners {
		p := bodyPair{node, o}
		q, has := b.queue[p]
		n := min(len(q), bodyPullMax-len(out))
		for _, x := range q[:n] {
			out = append(out, Map{"cert": Map{"text": x.Cert.Text, "sig": x.Cert.Sig}, "signal": Map{"text": x.Signal.Text, "sig": x.Signal.Sig}})
		}
		if n < len(q) {
			b.queue[p], more = q[n:], true
		} else if has {
			b.dropLocked(p)
		}
	}
	return out, more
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

// handsBodyRoute serves the three body routes. done=false means the path is not one of them.
func (g *Gateway) handsBodyRoute(w http.ResponseWriter, r *http.Request, k *APIKey, p, m string) (*apiErr, bool) {
	sm := handsSignalsRe.FindStringSubmatch(p)
	switch {
	case p != "/v1/embodied/body/signals" && p != "/v1/embodied/body/pull" && sm == nil:
		return nil, false
	case m != http.MethodPost:
		return newErr(405, "method not allowed", "method_not_allowed"), true
	case sm != nil:
		return g.bodyPull(w, r, k, sm[1]), true
	case p == "/v1/embodied/body/pull":
		return g.bodyNodePull(w, r, k), true
	}
	return g.bodySend(w, r, k), true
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
	to := make([]bodyPair, 0, len(cert.Nodes))
	for _, node := range cert.Nodes {
		if node != sg.From {
			to = append(to, bodyPair{node, cert.Owner})
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bodyLocked(now)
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
	if _, seen := b.nonces[sg.From+sg.Nonce]; seen {
		return newErr(409, "this signal was already relayed", "duplicate")
	}
	if !b.addressLocked(k.ID, to, now) {
		return newErr(429, "one key can signal at most 512 different machines, counted per body, within ten minutes", "rate_limit_exceeded")
	}
	b.nonces[sg.From+sg.Nonce] = now
	kept := 0
	for _, p := range to {
		if b.putLocked(p, bodyQueued{Cert: cs, Signal: ss, At: now}) {
			kept++
		}
	}
	log.Printf("embodied body: key %s sent a signal to %d nodes, %d kept", k.ID, len(to), kept)
	// SECURITY: the answer counts the nodes the cert names, not the ones that had room: whether a node listens here, and
	// to whom, is nobody else's business (CWE-203). The operator's log line has both numbers.
	return ok(w, Map{"queued_for": len(to)})
}

// bodyNodePull handles POST /v1/embodied/body/pull (ENW-26): the waiting signals of the named bodies for a node that
// proves its key. The node needs no hands registration, so a machine that offers nothing can still listen.
//
// Security: the proof covers the node, the bodies, the time and the API key of this call. Knowing a node key gives
// nothing (CWE-287), and a proof that another gateway received is worthless here (CWE-346). The gateway does not judge
// who the bodies are: it hands out only signals whose cert names this node, and the node checks each one again.
func (g *Gateway) bodyNodePull(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	body, e := g.readBodyLimit(w, r, 20<<10) // 255 keys of 64 characters with quotes and commas are 17 KB
	if e != nil {
		return e
	}
	ts, okTS := body["ts"].(float64)
	sig, _ := body["sig"].(string)
	node, _ := body["node"].(string)
	owners, okOwners := handsStrList(body["owners"], embodiedbody.MaxPullOwners, commonsHex64Re.MatchString)
	if len(body) != 4 || !okTS || ts != float64(int64(ts)) || !commonsHex64Re.MatchString(node) || !okOwners || len(owners) == 0 {
		return newErr(400, "body must be {node, owners: [1 to 255 different keys], ts, sig}", "invalid_request")
	}
	h := g.hands
	now := h.now()
	if embodiedbody.VerifyNodePull(node, embodiedbody.KeyAudience(bearer(r)), owners, int64(ts), sig, now) != nil {
		return newErr(401, "the pull proof does not verify with this node key and API key, or it is older than a minute", "bad_proof")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bodyLocked(now)
	b.listenLocked(k.ID, node, owners, now)
	out, more := b.takeLocked(node, owners)
	return ok(w, Map{"object": "list", "data": out, "more": more})
}

// bodyPull handles POST /v1/embodied/hands/{hp}/signals (ENW-9): the same for a registered provider and one body.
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
	b := h.bodyLocked(now)
	b.listenLocked(k.ID, p.Advert.NodeKey, []string{owner}, now)
	out, more := b.takeLocked(p.Advert.NodeKey, []string{owner})
	return ok(w, Map{"object": "list", "data": out, "more": more})
}
