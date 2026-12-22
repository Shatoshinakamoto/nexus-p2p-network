// signals.go -- signals between the machines on one person's device list (row ENW-26 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-body.md). It does what body.go does for a
// hands provider with a cert from an owner key, without the cert and without a registration: a person who keeps a signed
// device list (the fleet log, docs/features/fleet-membership-log.md) has already said which machines are theirs.
//
// How it fits together: every machine has its own verified copy of the list. The sender signs the event with its node key
// and tells the gateway, in a short cert it signs itself, which machines get it. The receiver takes a signal only when the
// machine that signed it is on the receiver's own copy of the list. So a machine that is removed from the list is cut off
// as soon as the other machines' copies have the removal, and no cert has to be made, copied or renewed.
//
// Inputs / trust boundaries: Members is the person's own list, already verified by the caller. Everything the gateway
// answers is untrusted until it verifies here.
//
// Security controls: deny by default: no list, an unreadable list or a list without this machine sends nothing and takes
// nothing (CWE-636, NIST AC-3); signatures over canonical text checked on receipt (CWE-347); the sender must be the one
// that signed the cert, so a member cannot pass on another machine's signal as its own; a signal is taken once and only as
// long as a relay may keep it (CWE-294); the pull proof is bound to the API key (CWE-346); fixed-grammar values only
// (CWE-20); a bounded number of answers per pull (CWE-400). The gateway can delay or withhold signals and sees which node
// keys signal each other; it cannot make, change or redirect one.
//
// Dependencies: Go standard library; embodiedbody (this module).
package embodiedhands

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
)

// ErrNotListed is returned when this machine is not on the device list, ErrNoOthers when it is the only one.
var (
	ErrNotListed = errors.New("this machine is not on the device list")
	ErrNoOthers  = errors.New("no other machine on the device list")
)

// maxPulls bounds the answers one Pull reads: a gateway that always says "more" cannot keep it busy (CWE-400).
const maxPulls = 8

// Signals sends events to and takes events from the other machines of one person's device list.
type Signals struct {
	// Gateway, Key, AllowHTTP and HTTP are as in Provider. All machines that signal each other use the same gateway.
	Gateway   string
	Key       string
	AllowHTTP bool // SECURITY-WARNING: for local tests only
	HTTP      *http.Client
	// NodeKey is this machine's identity key, the one the device list names. It never leaves the process.
	NodeKey ed25519.PrivateKey
	// Members returns the public keys (64 lowercase hex) on the device list, this machine's own among them, as this
	// machine knows them now. It is called for every Send and Pull, so a removal counts at once.
	Members func() ([]string, error)
	// Now is the clock; nil = time.Now.
	Now func() time.Time

	seen signalMemory
}

func (s *Signals) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Signals) call(ctx context.Context, path string, body, out any) error {
	_, err := gateway{s.Gateway, s.Key, s.AllowHTTP, s.HTTP}.call(ctx, http.MethodPost, path, body, out)
	return err
}

// list returns this machine's public key and the keys of the other machines.
func (s *Signals) list() (self string, others []string, err error) {
	if len(s.NodeKey) != ed25519.PrivateKeySize || s.Members == nil {
		return "", nil, errors.New("signals need a node key and a device list")
	}
	self = hex.EncodeToString(s.NodeKey.Public().(ed25519.PublicKey))
	members, err := s.Members()
	if err != nil {
		return "", nil, err
	}
	// SECURITY: a machine that was removed from the list neither sends nor listens (NIST AC-3).
	if !slices.Contains(members, self) {
		return "", nil, ErrNotListed
	}
	for _, m := range members {
		if m != self {
			others = append(others, m)
		}
	}
	if len(others) == 0 {
		return "", nil, ErrNoOthers
	}
	return self, others, nil
}

// Send signs an event word (and an optional 64-hex ref) for every other machine on the list and gives it to the gateway.
// It returns to how many machines it was addressed. The gateway keeps it for embodiedbody.QueueLife; there is no notice
// of delivery. A list of more than 15 other machines takes several requests; on an error the first ones may have gone out.
func (s *Signals) Send(ctx context.Context, event, ref string) (int, error) {
	self, others, err := s.list()
	if err != nil {
		return 0, err
	}
	now := s.now()
	certs, err := embodiedbody.MemberCerts(others, now, s.NodeKey)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, c := range certs {
		id, err := newSignalID() // one per cert: the gateway takes each id once
		if err != nil {
			return sent, err
		}
		sg, err := embodiedbody.SignSignal(self, event, ref, id, now, s.NodeKey)
		if err != nil {
			return sent, err
		}
		if err := s.call(ctx, "/v1/embodied/body/signals", map[string]any{"cert": c, "signal": sg}, nil); err != nil {
			return sent, err
		}
		sent += min(len(others)-sent, embodiedbody.MaxNodes-1)
	}
	return sent, nil
}

// Pull fetches the signals that wait for this machine and returns the ones that hold, the oldest first. Each signal comes
// once per Signals value; Signal.TS says when it was sent. Signals that do not verify are left out without an error, as
// anyone can send some to any node key.
//
// While a machine pulls at least every embodiedbody.QueueLife the gateway keeps places for the machines on its list, so
// nobody else can fill them.
func (s *Signals) Pull(ctx context.Context) ([]embodiedbody.Signal, error) {
	self, others, err := s.list()
	if err != nil {
		return nil, err
	}
	var got []embodiedbody.Signal
	for range maxPulls {
		ts, sig, err := embodiedbody.NodePullProof(embodiedbody.KeyAudience(s.Key), others, s.now(), s.NodeKey)
		if err != nil {
			return got, err
		}
		var out pulledSignals
		if err := s.call(ctx, "/v1/embodied/body/pull", map[string]any{"node": self, "owners": others, "ts": ts, "sig": sig}, &out); err != nil {
			return got, err
		}
		if len(out.Data) == 0 {
			break
		}
		// SECURITY: judged by the list as it is now, not as it was when the request went out: a machine removed in
		// between is refused (CWE-367).
		if self, others, err = s.list(); err != nil {
			return got, err
		}
		now := s.now()
		for _, it := range out.Data {
			c, err := embodiedbody.ParseCert(it.Cert, now)
			// SECURITY: the machine that signed the cert must be on this machine's own list (CWE-345, NIST AC-3).
			if err != nil || !slices.Contains(others, c.Owner) || !c.Has(self) {
				continue
			}
			sg, err := embodiedbody.VerifyRelayed(c, it.Signal, now)
			// SECURITY: and it must be the sender itself. Without this check a machine on the list could name any
			// other node key in its cert, a removed machine's too, and let it signal here.
			if err != nil || sg.From != c.Owner || !s.seen.first(sg, now) {
				continue
			}
			got = append(got, *sg)
		}
		if !out.More {
			break
		}
	}
	slices.SortStableFunc(got, func(a, b embodiedbody.Signal) int { return cmp.Compare(a.TS, b.TS) })
	return got, nil
}
