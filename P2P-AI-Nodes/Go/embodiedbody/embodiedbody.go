// Package embodiedbody is "one owner, one body" for the embodied P2P-AI network (row ENW-9 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md, with ENW-26; feature page docs/features/embodied-body.md). One person's nodes (PC,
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
//     body's signals (advertising someone else's node key gains nothing). There are two forms: a hands provider signs
//     its provider id, any other node signs its node key, the bodies it listens to and the API key it calls with.
//
// Two ways to say who belongs to a body: the owner signs one long-lived cert offline (SignCert), or the person keeps a
// signed device list (the fleet log, SHP-N1) and every machine signs a short-lived cert of its own that names the
// machines on the list (MemberCerts). In the second way the receiver checks the sender against its own copy of the
// list, so the cert only tells the gateway where a signal goes.
//
// Trust boundaries: certs, signals and proofs travel through gateways (untrusted); only signatures make them facts.
// The owner key and node keys are local secrets and never leave their machines.
//
// Security controls: deny by default, receivers must be in the owner-signed cert (NIST AC-3, AC-6); signatures with
// domain separation (CWE-347, SC-13); canonical bytes rebuilt from parsed values (CWE-347); strict grammars (event
// words, hex) so no free text travels (CWE-20, CWE-117, CWE-359); 60 s freshness window at the gateway, as long as the
// relay may keep a signal at the receiver, and caller-side de-duplication against replay (CWE-294); a pull proof is bound
// to the API key, so a gateway cannot use it at another gateway (CWE-346); bounded sizes (CWE-400).
//
// Dependencies: Go standard library only.
package embodiedbody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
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
	// Fresh is how far a signal or pull proof may be from the gateway's clock.
	Fresh = 60 * time.Second
	// QueueLife is how long a gateway keeps a signal for a node that does not fetch it.
	QueueLife = 10 * time.Minute
	// MaxCertLife bounds a cert's validity window.
	MaxCertLife = 400 * 24 * time.Hour
	// MemberCertLife is the validity of a cert a machine signs for one signal (MemberCerts): long enough that it is
	// still valid when the signal is fetched at the last moment, and not much longer.
	MemberCertLife = 15 * time.Minute
	// MaxPullOwners is the most bodies a node can name in one pull proof: all other machines of a full device list.
	MaxPullOwners = 255
	// relaySkew is how far the clocks of a sender and a receiver may be apart: the gateway takes a signal and a pull
	// proof that are up to Fresh away from its own clock, one in each direction.
	relaySkew = 2 * Fresh
	// RelayMemory is how long a receiver has to remember a signal it took, so that it cannot be handed the same one
	// again: from a clock ahead by relaySkew until VerifyRelayed itself calls it too old (CWE-294).
	RelayMemory = QueueLife + 2*relaySkew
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
	nonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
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

// MemberCerts signs the certs for one signal from this machine to the other machines of its person's device list. The
// machine itself is the owner, so no separate owner key exists. members are the public keys on the list; this machine's
// own key may be among them. A cert holds at most MaxNodes nodes, so a long list gives several certs, each naming this
// machine and up to MaxNodes-1 others. Without another machine the result is empty. The certs count from Fresh before
// now, so a machine whose clock is behind takes them too.
//
// Security: a cert of this kind gives nobody any right. It tells the gateway where the signal goes; the receiver decides
// by its own copy of the device list whether it takes signals from this machine (NIST AC-3).
func MemberCerts(members []string, now time.Time, node ed25519.PrivateKey) ([]Signed, error) {
	self := hex.EncodeToString(node.Public().(ed25519.PublicKey))
	var others []string
	for _, m := range members {
		if m != self {
			others = append(others, m)
		}
	}
	sort.Strings(others)
	var out []Signed
	for len(others) > 0 {
		n := min(len(others), MaxNodes-1)
		from := now.Add(-Fresh)
		c, err := SignCert(append([]string{self}, others[:n]...), from, from.Add(MemberCertLife), node)
		if err != nil {
			return nil, err // a malformed or repeated key: nothing is sent to anyone
		}
		out, others = append(out, c), others[n:]
	}
	return out, nil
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
	if !hex64Re.MatchString(s.Body) || !hex64Re.MatchString(s.From) || !ValidEvent(s.Event, s.Ref) || s.TS <= 0 || !nonceRe.MatchString(s.Nonce) {
		return ErrBad
	}
	return nil
}

// ValidEvent reports whether a signal can carry event and ref: a word of at most 48 lowercase letters, digits, "_", "."
// and "-" that starts with a letter, and nothing or 64 hex characters. There is no room for free text (CWE-359).
func ValidEvent(event, ref string) bool {
	return eventRe.MatchString(event) && (ref == "" || hex64Re.MatchString(ref))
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
// sender's signature, freshness. It is the gateway's check, at the moment the signal is sent. De-duplication by nonce is
// the caller's job.
func VerifySignal(c *Cert, s Signed, now time.Time) (*Signal, error) {
	return verifySignal(c, s, now, Fresh, Fresh)
}

// VerifyRelayed is the receiver's check. It is VerifySignal, but the signal may be as old as a gateway keeps one
// (QueueLife), plus what the clocks may differ (relaySkew): a machine that slept for some minutes still gets it.
// Signal.TS says when it was sent, so a local rule can ignore an old one. The caller has to remember what it took for
// RelayMemory (CWE-294).
func VerifyRelayed(c *Cert, s Signed, now time.Time) (*Signal, error) {
	return verifySignal(c, s, now, QueueLife+relaySkew, relaySkew)
}

// verifySignal checks everything about a signal; it may be at most maxAge old and at most maxAhead in the future.
func verifySignal(c *Cert, s Signed, now time.Time, maxAge, maxAhead time.Duration) (*Signal, error) {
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
	if d := now.Sub(time.UnixMilli(sg.TS)); d > maxAge || d < -maxAhead {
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

// KeyAudience is the part of a node pull proof that ties it to the API key of the call: a hash both sides can work out
// and that says nothing about the key.
func KeyAudience(apiKey string) string {
	h := sha256.Sum256([]byte("P2P-EMBODIED-PULL-KEY-V1\n" + apiKey))
	return hex.EncodeToString(h[:])
}

// nodePullText is the signed text of a node pull proof. "node" in the place of the provider id keeps the two forms of
// the proof apart (a provider id starts with hp_).
func nodePullText(node, audience string, owners []string, ts int64) (string, error) {
	if !hex64Re.MatchString(node) || !hex64Re.MatchString(audience) || len(owners) == 0 || len(owners) > MaxPullOwners {
		return "", ErrBad
	}
	o := append([]string(nil), owners...)
	sort.Strings(o)
	for i, x := range o {
		if !hex64Re.MatchString(x) || (i > 0 && o[i-1] == x) {
			return "", ErrBad
		}
	}
	return fmt.Sprintf("node\n%s\n%s\n%d\n%s", node, audience, ts, strings.Join(o, ",")), nil
}

// NodePullProof signs "this node, calling with this API key, now asks for the signals of these bodies".
//
// Security: the audience binds the proof to one API key, so a gateway that receives it cannot fetch the node's signals
// from another gateway with it (CWE-346).
func NodePullProof(audience string, owners []string, now time.Time, node ed25519.PrivateKey) (ts int64, sig string, err error) {
	ts = now.UnixMilli()
	t, err := nodePullText(hex.EncodeToString(node.Public().(ed25519.PublicKey)), audience, owners, ts)
	if err != nil {
		return 0, "", err
	}
	return ts, hex.EncodeToString(ed25519.Sign(node, []byte(PullPrefix+t))), nil
}

// VerifyNodePull checks a node pull proof for node key nodeHex.
func VerifyNodePull(nodeHex, audience string, owners []string, ts int64, sig string, now time.Time) error {
	t, err := nodePullText(nodeHex, audience, owners, ts)
	if err != nil {
		return err
	}
	if d := now.Sub(time.UnixMilli(ts)); d > Fresh || d < -Fresh {
		return ErrStale
	}
	return verify(nodeHex, PullPrefix, t, sig)
}

// Equal reports whether two signed values carry the same bytes (used for de-duplication).
func Equal(a, b Signed) bool { return bytes.Equal([]byte(a.Text), []byte(b.Text)) && a.Sig == b.Sig }
