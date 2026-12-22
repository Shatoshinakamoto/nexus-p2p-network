// body.go -- the node side of "one owner, one body" (row ENW-9 of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page
// docs/features/embodied-body.md). A node of the owner's body sends signed event words to the owner's other nodes
// through the gateway and pulls the ones addressed to it; the owner's local OnSignal rule decides what happens
// ("when the build finishes on the PC, tell me on the phone"). Rules never leave the machine.
//
// Trust boundaries: everything pulled from the gateway is untrusted until the cert (owner key) and the signal (sender
// node key) verify here again.
//
// Security controls: re-verification of cert and signal on receipt (CWE-347); the receiving node must be in the cert
// (NIST AC-3); a signal is taken once and only as long as a relay may keep it, with a local memory against replays
// (CWE-294); the node key signs a pull proof and never leaves the process; OnSignal receives verified, fixed-grammar
// values only (CWE-20).
//
// A machine that has the person's signed device list needs no cert and no provider: see signals.go (ENW-26).
package embodiedhands

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
)

// Body is the owner's opt-in to body signals.
type Body struct {
	// Cert is the owner-signed list of the body's node keys.
	Cert embodiedbody.Signed
	// Key is this node's Ed25519 key (its public half must be Advert.NodeKey and listed in Cert).
	Key ed25519.PrivateKey
	// OnSignal is the owner's local rule; it gets only verified signals from other nodes of the body. A signal may
	// have waited at the gateway for some minutes (embodiedbody.QueueLife): Signal.TS says when it was sent.
	OnSignal func(embodiedbody.Signal)

	seen signalMemory
}

// signalMemory holds the signals this process took, for as long as one of them could be taken again.
type signalMemory struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// first reports whether sg is new, and remembers it.
//
// Security: the gateway is not trusted to hand out a signal once (CWE-294). The memory ends with the process.
func (m *signalMemory) first(sg *embodiedbody.Signal, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for n, t := range m.seen {
		if now.Sub(t) > embodiedbody.RelayMemory {
			delete(m.seen, n)
		}
	}
	if _, has := m.seen[sg.From+sg.Nonce]; has {
		return false
	}
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	m.seen[sg.From+sg.Nonce] = now
	return true
}

// pulledSignals is the gateway's answer to a pull: untrusted until every cert and signal verifies here.
type pulledSignals struct {
	Data []struct {
		Cert   embodiedbody.Signed `json:"cert"`
		Signal embodiedbody.Signed `json:"signal"`
	} `json:"data"`
	More bool `json:"more"`
}

// newSignalID returns 32 random hex characters.
func newSignalID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil { // SECURITY: CSPRNG (CWE-338)
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (p *Provider) bodyCert() (*embodiedbody.Cert, error) {
	if p.Body == nil {
		return nil, errors.New("no body configured")
	}
	c, err := embodiedbody.ParseCert(p.Body.Cert, p.now())
	if err != nil {
		return nil, err
	}
	if len(p.Body.Key) != ed25519.PrivateKeySize || hex.EncodeToString(p.Body.Key.Public().(ed25519.PublicKey)) != p.Advert.NodeKey ||
		!c.Has(p.Advert.NodeKey) {
		return nil, embodiedbody.ErrNotMember
	}
	return c, nil
}

// SendSignal sends an event word (and optional 64-hex ref) to the owner's other nodes.
func (p *Provider) SendSignal(ctx context.Context, event, ref string) error {
	c, err := p.bodyCert()
	if err != nil {
		return err
	}
	id, err := newSignalID()
	if err != nil {
		return err
	}
	s, err := embodiedbody.SignSignal(c.Owner, event, ref, id, p.now(), p.Body.Key)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, http.MethodPost, "/v1/embodied/body/signals", map[string]any{"cert": p.Body.Cert, "signal": s}, nil)
	return err
}

// PullSignals fetches this node's queued signals, verifies each and hands the good ones to OnSignal. It returns how
// many were delivered.
func (p *Provider) PullSignals(ctx context.Context) (int, error) {
	id := p.ID() // one id for the proof and the path, also when Serve registers again meanwhile
	if id == "" {
		return 0, errors.New("not registered")
	}
	own, err := p.bodyCert()
	if err != nil {
		return 0, err
	}
	ts, sig := embodiedbody.PullProof(id, p.now(), p.Body.Key)
	var out pulledSignals
	if _, err := p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+id+"/signals", map[string]any{"ts": ts, "sig": sig, "owner": own.Owner}, &out); err != nil {
		return 0, err
	}
	b, now, n := p.Body, p.now(), 0
	for _, it := range out.Data {
		// SECURITY: verify again here; the gateway is not trusted (CWE-347), and this node must be in that cert.
		// SECURITY: only the OWNER's own body counts: anyone can sign a cert that lists this node, so a cert from
		// another owner key is dropped (NIST AC-3, CWE-345).
		c, err := embodiedbody.ParseCert(it.Cert, now)
		if err != nil || c.Owner != own.Owner || !c.Has(p.Advert.NodeKey) {
			continue
		}
		sg, err := embodiedbody.VerifyRelayed(c, it.Signal, now)
		if err != nil || sg.From == p.Advert.NodeKey || !b.seen.first(sg, now) {
			continue
		}
		if b.OnSignal != nil {
			b.OnSignal(*sg)
		}
		n++
	}
	return n, nil
}
