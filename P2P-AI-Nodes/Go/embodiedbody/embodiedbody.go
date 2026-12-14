// Package embodiedbody is "one owner, one body" for the embodied P2P-AI network (row ENW-9 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-body.md). One person's nodes (PC,
// laptop, phone, home server) form a private body: an event on one node ("build.finished" on the PC) reaches the
// owner's other nodes, whose own local rules decide what to do ("tell me on the phone"). The gateway only relays;
// rules never leave the owner's machines.
//
// Three signed things, all Ed25519 with domain-separated prefixes over canonical JSON (keys sorted, no spaces):
//   - Cert ("P2P-EMBODIED-BODY-V1\n"): the owner's key lists the node keys of the body (1-16) and a validity window
//     (at most 400 days). Only nodes in a valid cert receive the body's signals, so the body is never public.
//   - Signal ("P2P-EMBODIED-SIGNAL-V1\n"): a node of the body announces an event word, optionally with a 64-hex ref
//     (e.g. a receipt or file digest), signed by its own node key, stamped with a time. Receivers verify it themselves.
//   - Pull proof ("P2P-EMBODIED-PULL-V1\n"): a node proves it holds its node key before the gateway hands it the
//     body's signals (advertising someone else's node key gains nothing).
//
// Trust boundaries: certs, signals and proofs travel through gateways (untrusted); only signatures make them facts.
// The owner key and node keys are local secrets and never leave their machines.
//
// Security controls: deny by default, receivers must be in the owner-signed cert (NIST AC-3, AC-6); signatures with
// domain separation (CWE-347, SC-13); canonical bytes rebuilt from parsed values (CWE-347); strict grammars (event
// words, hex) so no free text travels (CWE-20, CWE-117, CWE-359); 60 s freshness window and caller-side de-duplication
// against replay (CWE-294); bounded sizes (CWE-400).
//
// Dependencies: Go standard library only.
package embodiedbody

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Prefixes domain-separate the three signatures.
const (
	CertPrefix   = "P2P-EMBODIED-BODY-V1\n"
	SignalPrefix = "P2P-EMBODIED-SIGNAL-V1\n"
	PullPrefix   = "P2P-EMBODIED-PULL-V1\n"
	// MaxNodes is the most nodes in one body.
	MaxNodes = 16
	// Fresh is how far a signal or pull proof may be from the receiver's clock.
	Fresh = 60 * time.Second
	// MaxCertLife bounds a cert's validity window.
	MaxCertLife = 400 * 24 * time.Hour
)

// Errors are fixed words (CWE-117, CWE-209).
var (
	ErrBad       = errors.New("bad_body")
	ErrSignature = errors.New("bad_body_signature")
	ErrNotMember = errors.New("not_in_body")
	ErrStale     = errors.New("stale")
)

var (
	hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	eventRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,47}$`)
	hpRe    = regexp.MustCompile(`^hp_[0-9a-f]{16}$`)
)

// Cert lists a body's nodes, signed by the owner.
type Cert struct {
	V        int      `json:"v"`
	Owner    string   `json:"owner"`
	Nodes    []string `json:"nodes"`
	IssuedAt int64    `json:"issued_at"`
	NotAfter int64    `json:"not_after"`
}

// Signed is a cert or signal on the wire: the canonical text and its signature.
type Signed struct {
	Text string `json:"text"`
	Sig  string `json:"sig"`
}

func (c Cert) canonical() string {
	nodes := append([]string(nil), c.Nodes...)
	sort.Strings(nodes)
	q := make([]string, len(nodes))
	for i, n := range nodes {
		q[i] = `"` + n + `"`
	}
	return fmt.Sprintf(`{"issued_at":%d,"nodes":[%s],"not_after":%d,"owner":"%s","v":1}`, c.IssuedAt, strings.Join(q, ","), c.NotAfter, c.Owner)
}

func (c Cert) check() error {
	if c.V != 1 || !hex64Re.MatchString(c.Owner) || len(c.Nodes) == 0 || len(c.Nodes) > MaxNodes || c.IssuedAt <= 0 ||
		c.NotAfter <= c.IssuedAt || time.Duration(c.NotAfter-c.IssuedAt)*time.Millisecond > MaxCertLife {
		return ErrBad
	}
	seen := map[string]bool{}
	for _, n := range c.Nodes {
		if !hex64Re.MatchString(n) || seen[n] {
			return ErrBad
		}
		seen[n] = true
	}
	return nil
}

// Has reports whether node is in the body.
func (c Cert) Has(node string) bool {
	for _, n := range c.Nodes {
		if n == node {
			return true
		}
	}
	return false
}

// ID is the body id: the owner's public key names the body.
func (c Cert) ID() string { return c.Owner }

// SignCert signs a cert with the owner's key (the owner field is filled from it).
func SignCert(nodes []string, issued, notAfter time.Time, owner ed25519.PrivateKey) (Signed, error) {
	c := Cert{V: 1, Owner: hex.EncodeToString(owner.Public().(ed25519.PublicKey)), Nodes: nodes, IssuedAt: issued.UnixMilli(), NotAfter: notAfter.UnixMilli()}
	if err := c.check(); err != nil {
		return Signed{}, err
	}
	t := c.canonical()
	return Signed{Text: t, Sig: hex.EncodeToString(ed25519.Sign(owner, []byte(CertPrefix+t)))}, nil
}

func strictDecode(text string, v any) error {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrBad
	}
	return nil
}

func verify(pubHex, prefix, text, sigHex string) error {
	pk, err1 := hex.DecodeString(pubHex)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return ErrSignature
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), []byte(prefix+text), sig) {
		return ErrSignature
	}
	return nil
}

// ParseCert verifies a signed cert at time now. The text must be exactly the canonical form (CWE-347).
func ParseCert(s Signed, now time.Time) (*Cert, error) {
	if len(s.Text) > 4096 {
		return nil, ErrBad
	}
	var c Cert
	if err := strictDecode(s.Text, &c); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil || c.canonical() != s.Text {
		return nil, ErrBad
	}
	if err := verify(c.Owner, CertPrefix, s.Text, s.Sig); err != nil {
		return nil, err
	}
	if n := now.UnixMilli(); n < c.IssuedAt-Fresh.Milliseconds() || n >= c.NotAfter {
		return nil, ErrStale
	}
	return &c, nil
}

// Signal is one event of a body.
type Signal struct {
	Body  string `json:"body"`
	From  string `json:"from"`
	Event string `json:"event"`
	Ref   string `json:"ref"`
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
}

func (s Signal) canonical() string {
	return fmt.Sprintf(`{"body":"%s","event":"%s","from":"%s","nonce":"%s","ref":"%s","ts":%d}`, s.Body, s.Event, s.From, s.Nonce, s.Ref, s.TS)
}

func (s Signal) check() error {
	if !hex64Re.MatchString(s.Body) || !hex64Re.MatchString(s.From) || !eventRe.MatchString(s.Event) ||
		(s.Ref != "" && !hex64Re.MatchString(s.Ref)) || s.TS <= 0 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(s.Nonce) {
		return ErrBad
	}
	return nil
}

// SignSignal signs an event from a node of the body. nonce must be 32 hex from a CSPRNG (caller).
func SignSignal(body, event, ref, nonce string, now time.Time, node ed25519.PrivateKey) (Signed, error) {
	s := Signal{Body: body, From: hex.EncodeToString(node.Public().(ed25519.PublicKey)), Event: event, Ref: ref, TS: now.UnixMilli(), Nonce: nonce}
	if err := s.check(); err != nil {
		return Signed{}, err
	}
	t := s.canonical()
	return Signed{Text: t, Sig: hex.EncodeToString(ed25519.Sign(node, []byte(SignalPrefix+t)))}, nil
}

// VerifySignal checks a signed signal against a verified cert at time now: canonical text, sender in the body,
// sender's signature, freshness. De-duplication by nonce is the caller's job.
func VerifySignal(c *Cert, s Signed, now time.Time) (*Signal, error) {
	if len(s.Text) > 1024 {
		return nil, ErrBad
	}
	var sg Signal
	if err := strictDecode(s.Text, &sg); err != nil {
		return nil, err
	}
	if err := sg.check(); err != nil || sg.canonical() != s.Text {
		return nil, ErrBad
	}
	if sg.Body != c.Owner || !c.Has(sg.From) {
		return nil, ErrNotMember
	}
	if err := verify(sg.From, SignalPrefix, s.Text, s.Sig); err != nil {
		return nil, err
	}
	if d := now.Sub(time.UnixMilli(sg.TS)); d > Fresh || d < -Fresh {
		return nil, ErrStale
	}
	return &sg, nil
}

// PullProof signs "this node, polling as provider hp, now" with the node key.
func PullProof(hp string, now time.Time, node ed25519.PrivateKey) (ts int64, sig string) {
	ts = now.UnixMilli()
	return ts, hex.EncodeToString(ed25519.Sign(node, []byte(fmt.Sprintf("%s%s\n%d", PullPrefix, hp, ts))))
}

// VerifyPull checks a pull proof for node key nodeHex.
func VerifyPull(nodeHex, hp string, ts int64, sig string, now time.Time) error {
	if !hpRe.MatchString(hp) || !hex64Re.MatchString(nodeHex) {
		return ErrBad
	}
	if d := now.Sub(time.UnixMilli(ts)); d > Fresh || d < -Fresh {
		return ErrStale
	}
	return verify(nodeHex, PullPrefix, fmt.Sprintf("%s\n%d", hp, ts), sig)
}

// Equal reports whether two signed values carry the same bytes (used for de-duplication).
func Equal(a, b Signed) bool { return bytes.Equal([]byte(a.Text), []byte(b.Text)) && a.Sig == b.Sig }
