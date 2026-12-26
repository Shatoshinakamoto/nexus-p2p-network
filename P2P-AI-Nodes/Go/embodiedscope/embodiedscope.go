// Package embodiedscope is the deny-by-default permission grammar for "remote hands" on the embodied P2P-AI
// network (rows EMB-43, EMB-47, ENW-6 and ENW-12 of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page
// docs/features/embodied-remote-hands-scope.md).
//
// A node may act in apps or devices for someone else only when ALL of these hold:
//  1. its owner switched that capability on, for named apps, with a sandbox kind (Policy; nothing is on by default);
//  2. the requester signed a Scope for this one task, naming this node, the capability, the apps, the intents and
//     the sandbox, valid for at most 30 minutes;
//  3. the scope's id and the requester's key are not on the master's signed revocation list, and that list is fresh;
//  4. a lease is live (default 120 s, renewed by heartbeat, never past the scope's end): a lapsed lease stops the
//     executor at the next step (dead-man stop, ENW-6);
//  5. every step passes Check: intent and app in scope, reversibility within the scope's limit, step budget left,
//     vault handles named in the scope (values never travel, ENW-4).
//
// Irreversible actions are not expressible: the intent menu has no pay, send, publish, delete or credential intent,
// and the reversibility limit can only be "undoable" or "compensable" (ENW-12). A step the executor classifies as
// irreversible is refused whatever the scope says.
//
// Inputs / trust boundary: Scope and revocation bytes come from the network (untrusted); Policy is the owner's local
// configuration (trusted); steps come from the node's own planner, which may be steered by a model (untrusted
// intent), so every step is checked here before an effector runs.
//
// Security controls: deny by default (NIST AC-3, AC-6, OWASP LLM06 excessive agency); Ed25519 signatures with
// domain-separation prefixes so a scope signature can never be replayed as another message (CWE-347, NIST SC-13);
// canonical JSON (re-encode must equal the signed bytes, CWE-20/CWE-436); allow-listed menus and patterns for every
// field (CWE-20); short validity, leases and step budgets (CWE-400, CWE-613); fail closed on a stale or missing
// revocation list when the owner requires one (CWE-636, NIST IA-5(2)); time from the caller so tests are exact.
//
// Dependencies: Go standard library only.
package embodiedscope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	// ScopePrefix domain-separates scope signatures.
	ScopePrefix = "P2P-EMBODIED-SCOPE-V1\n"
	// RevocationsPrefix domain-separates revocation-list signatures.
	RevocationsPrefix = "P2P-EMBODIED-REVOCATIONS-V1\n"
	// MaxValidity is the longest a scope may be valid.
	MaxValidity = 30 * time.Minute
	// DefaultLease is the lease length when the scope does not ask for another.
	DefaultLease = 120 * time.Second
	// MaxScopeBytes bounds a scope on the wire.
	MaxScopeBytes = 16 << 10
	// MaxRevocationBytes bounds a revocation list on the wire.
	MaxRevocationBytes = 4 << 20
	skew               = 2 * time.Minute
)

// Capabilities is the menu of embodied capabilities a node can offer. Anything else is refused.
var Capabilities = []string{
	"desktop.app",           // drive a desktop app through accessibility trees (atlas + skills)
	"browser.page",          // drive a web page in an isolated browser profile
	"document.edit",         // edit a document through its structure (EMB-25 document twin)
	"files.organise",        // move/rename files inside a scope folder (saga journal undo)
	"phone.app",             // drive a phone app
	"device.print",          // print a document the requester supplied
	"device.camera.capture", // take a picture with a camera the owner pointed somewhere
	"robot.move",            // move a robot arm inside an owner-signed envelope
	"rehearsal.vm",          // run a dry run in a throwaway VM (EMB-44)
}

// Intents is the menu of step intents. There is deliberately no pay, send, publish, delete or credential intent
// (ENW-12): those cannot be granted to remote hands at all.
var Intents = []string{
	"navigate", "read", "click", "type_handle", "select", "scroll",
	"edit_document", "create_file", "move_file", "rename_file",
	"print", "capture", "move_robot", "wait",
}

// Sandboxes is the menu of isolation kinds. "none" does not exist.
var Sandboxes = []string{"vm", "overlay", "container", "device_envelope"}

// Reversibility classes, ordered from safest. "irreversible" is never allowed.
const (
	Undoable     = "undoable"
	Compensable  = "compensable"
	Irreversible = "irreversible"
)

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	scopeID  = regexp.MustCompile(`^sc_[0-9a-f]{32}$`)
	appRe    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	handleRe = regexp.MustCompile(`^vault:[a-z0-9_]{1,32}(\.[a-z0-9_]{1,32}){0,4}$`)
	nonceRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Error codes. They are fixed words so logs and answers never carry input text (CWE-117).
var (
	ErrBad            = errors.New("bad_scope")
	ErrSignature      = errors.New("bad_signature")
	ErrNotForThisNode = errors.New("not_for_this_node")
	ErrNotOffered     = errors.New("capability_not_offered")
	ErrAppNotAllowed  = errors.New("app_not_allowed")
	ErrSandbox        = errors.New("sandbox_not_offered")
	ErrRequester      = errors.New("requester_not_allowed")
	ErrNotYet         = errors.New("scope_not_yet_valid")
	ErrExpired        = errors.New("scope_expired")
	ErrRevoked        = errors.New("revoked")
	ErrRevocations    = errors.New("revocations_stale")
	ErrLease          = errors.New("lease_lapsed")
	ErrIntent         = errors.New("intent_not_in_scope")
	ErrIrreversible   = errors.New("irreversible_refused")
	ErrReversibility  = errors.New("reversibility_over_limit")
	ErrBudget         = errors.New("step_budget_spent")
	ErrHandle         = errors.New("handle_not_in_scope")
)

// Envelope bounds a physical device (robot.move). Units are whole millimetres per second, newtons and a zone id the
// owner named.
type Envelope struct {
	MaxSpeedMMS int    `json:"max_speed_mm_s"`
	MaxForceN   int    `json:"max_force_n"`
	Zone        string `json:"zone"`
}

// Scope is one task's permission. Field order is the canonical order.
type Scope struct {
	V              int       `json:"v"`
	ID             string    `json:"id"`
	Requester      string    `json:"requester"`
	Node           string    `json:"node"`
	Capability     string    `json:"capability"`
	Apps           []string  `json:"apps"`
	Intents        []string  `json:"intents"`
	MaxReversible  string    `json:"max_reversibility"`
	Sandbox        string    `json:"sandbox"`
	MaxSteps       int       `json:"max_steps"`
	LeaseS         int       `json:"lease_s"`
	IssuedAt       int64     `json:"issued_at"`
	NotAfter       int64     `json:"not_after"`
	VaultHandles   []string  `json:"vault_handles"`
	Envelope       *Envelope `json:"envelope,omitempty"`
	RequesterNonce string    `json:"nonce"`
}

// Signed is a scope on the wire: the canonical scope JSON text and an Ed25519 signature over ScopePrefix + text.
type Signed struct {
	Scope string `json:"scope"`
	Sig   string `json:"sig"`
}

// canonical returns the canonical JSON text of s (struct order, no spaces, no HTML escaping).
func canonical(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// Sign makes a signed scope. The requester's key signs; s.Requester is set from it.
//
// Errors: ErrBad when the scope would not pass Parse's shape checks.
func Sign(s Scope, priv ed25519.PrivateKey) (Signed, error) {
	s.Requester = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	if err := shape(&s); err != nil {
		return Signed{}, err
	}
	t, err := canonical(&s)
	if err != nil {
		return Signed{}, ErrBad
	}
	return Signed{Scope: t, Sig: hex.EncodeToString(ed25519.Sign(priv, []byte(ScopePrefix+t)))}, nil
}

// Parse verifies a signed scope's signature and shape. It does not decide whether this node accepts it (Admit).
//
// Errors: ErrBad, ErrSignature.
func Parse(raw []byte) (*Scope, error) {
	if len(raw) == 0 || len(raw) > MaxScopeBytes {
		return nil, ErrBad
	}
	var w Signed
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || len(w.Sig) != 128 {
		return nil, ErrBad
	}
	var s Scope
	d2 := json.NewDecoder(strings.NewReader(w.Scope))
	d2.DisallowUnknownFields()
	if err := d2.Decode(&s); err != nil {
		return nil, ErrBad
	}
	// SECURITY: canonical form, so every reader agrees on what was signed (CWE-20, CWE-436).
	if c, err := canonical(&s); err != nil || c != w.Scope {
		return nil, ErrBad
	}
	if err := shape(&s); err != nil {
		return nil, err
	}
	pk, _ := hex.DecodeString(s.Requester)
	sig, err := hex.DecodeString(w.Sig)
	if err != nil {
		return nil, ErrBad
	}
	// SECURITY: domain-separated Ed25519 signature by the requester (CWE-347, NIST SC-13).
	if !ed25519.Verify(ed25519.PublicKey(pk), []byte(ScopePrefix+w.Scope), sig) {
		return nil, ErrSignature
	}
	return &s, nil
}

// shape checks every field against its menu, pattern or range (CWE-20).
func shape(s *Scope) error {
	if s.V != 1 || !scopeID.MatchString(s.ID) || !hex64Re.MatchString(s.Requester) || !hex64Re.MatchString(s.Node) {
		return ErrBad
	}
	if !in(Capabilities, s.Capability) || !in(Sandboxes, s.Sandbox) {
		return ErrBad
	}
	if len(s.Apps) == 0 || len(s.Apps) > 8 || len(s.Intents) == 0 || len(s.Intents) > len(Intents) {
		return ErrBad
	}
	for _, a := range s.Apps {
		if !appRe.MatchString(a) {
			return ErrBad
		}
	}
	for _, i := range s.Intents {
		if !in(Intents, i) {
			return ErrBad
		}
	}
	// SECURITY: irreversible is not a grantable limit (ENW-12).
	if s.MaxReversible != Undoable && s.MaxReversible != Compensable {
		return ErrBad
	}
	if s.MaxSteps < 1 || s.MaxSteps > 200 || s.LeaseS < 10 || s.LeaseS > 600 {
		return ErrBad
	}
	if s.IssuedAt <= 0 || s.NotAfter <= s.IssuedAt || time.Duration(s.NotAfter-s.IssuedAt)*time.Millisecond > MaxValidity {
		return ErrBad
	}
	if len(s.VaultHandles) > 32 {
		return ErrBad
	}
	for _, h := range s.VaultHandles {
		if !handleRe.MatchString(h) {
			return ErrBad
		}
	}
	if !nonceRe.MatchString(s.RequesterNonce) {
		return ErrBad
	}
	// A robot needs an envelope; nothing else may carry one.
	if (s.Capability == "robot.move") != (s.Envelope != nil) {
		return ErrBad
	}
	if e := s.Envelope; e != nil {
		if e.MaxSpeedMMS < 1 || e.MaxSpeedMMS > 250 || e.MaxForceN < 1 || e.MaxForceN > 150 || !appRe.MatchString(e.Zone) {
			return ErrBad
		}
		if s.Sandbox != "device_envelope" {
			return ErrBad
		}
	}
	return nil
}

func in(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Offer is one capability the owner switched on.
type Offer struct {
	// Apps the owner allows for this capability (exact ids). Empty allows none.
	Apps []string `json:"apps"`
	// Sandboxes this node can provide for it.
	Sandboxes []string `json:"sandboxes"`
	// Envelope, for robot.move: the owner's own limits; a scope's envelope must fit inside it.
	Envelope *Envelope `json:"envelope,omitempty"`
}

// Policy is the owner's local configuration. The zero value accepts nothing.
type Policy struct {
	// Node is this node's own public key (hex).
	Node string
	// Offers maps a capability to the owner's offer. A capability absent here is off.
	Offers map[string]Offer
	// Requesters, when not empty, is the only list of requester keys accepted.
	Requesters []string
	// RequireRevocations makes a fresh revocation list mandatory (recommended on public networks).
	RequireRevocations bool
	// RevocationsMaxAge is how old a list may be (default 1 h).
	RevocationsMaxAge time.Duration
}

// Revocations is a verified revocation list.
type Revocations struct {
	IssuedAt time.Time
	scopes   map[string]bool
	keys     map[string]bool
}

// revocationWire is the signed list. Fields are in sorted key order, so the canonical form equals the private master repository
// master's canonicalize() (sorted keys, no spaces) and both sides sign the same bytes.
type revocationWire struct {
	IssuedAt int64    `json:"issued_at"`
	Keys     []string `json:"keys"`
	Scopes   []string `json:"scopes"`
	V        int      `json:"v"`
}

// signedList is a revocation list on the wire: canonical list text and an Ed25519 signature (hex) over
// RevocationsPrefix + text.
type signedList struct {
	List string `json:"list"`
	Sig  string `json:"sig"`
}

// SignRevocations makes a signed revocation list (the master's side; used by tests and tools).
func SignRevocations(issued time.Time, scopes, keys []string, priv ed25519.PrivateKey) ([]byte, error) {
	w := revocationWire{IssuedAt: issued.UnixMilli(), Keys: nonNil(keys), Scopes: nonNil(scopes), V: 1}
	t, err := canonical(&w)
	if err != nil {
		return nil, ErrBad
	}
	return json.Marshal(signedList{List: t, Sig: hex.EncodeToString(ed25519.Sign(priv, []byte(RevocationsPrefix+t)))})
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// ParseRevocations verifies a revocation list against the pinned master keys (hex). Errors: ErrBad, ErrSignature.
func ParseRevocations(raw []byte, masterKeys []string, now time.Time) (*Revocations, error) {
	if len(raw) == 0 || len(raw) > MaxRevocationBytes {
		return nil, ErrBad
	}
	var s signedList
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, ErrBad
	}
	var w revocationWire
	d2 := json.NewDecoder(strings.NewReader(s.List))
	d2.DisallowUnknownFields()
	if err := d2.Decode(&w); err != nil || w.V != 1 {
		return nil, ErrBad
	}
	if c, err := canonical(&w); err != nil || c != s.List {
		return nil, ErrBad
	}
	sig, err := hex.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrBad
	}
	good := false
	for _, k := range masterKeys {
		pk, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(k)))
		if err == nil && len(pk) == ed25519.PublicKeySize && ed25519.Verify(pk, []byte(RevocationsPrefix+s.List), sig) {
			good = true
			break
		}
	}
	if !good {
		return nil, ErrSignature
	}
	if time.UnixMilli(w.IssuedAt).After(now.Add(skew)) {
		return nil, ErrBad
	}
	r := &Revocations{IssuedAt: time.UnixMilli(w.IssuedAt), scopes: map[string]bool{}, keys: map[string]bool{}}
	for _, x := range w.Scopes {
		if !scopeID.MatchString(x) {
			return nil, ErrBad
		}
		r.scopes[x] = true
	}
	for _, x := range w.Keys {
		if !hex64Re.MatchString(x) {
			return nil, ErrBad
		}
		r.keys[x] = true
	}
	return r, nil
}

// Admit decides whether this node accepts a parsed scope now. It returns a Session for Check and lease handling.
//
// Security: deny by default; every condition of the package comment, points 1-3 (NIST AC-3, AC-6).
func Admit(s *Scope, p Policy, rev *Revocations, now time.Time) (*Session, error) {
	if s == nil || !hex64Re.MatchString(p.Node) || s.Node != p.Node {
		return nil, ErrNotForThisNode
	}
	off, ok := p.Offers[s.Capability]
	if !ok {
		return nil, ErrNotOffered
	}
	for _, a := range s.Apps {
		if !in(off.Apps, a) {
			return nil, ErrAppNotAllowed
		}
	}
	if !in(off.Sandboxes, s.Sandbox) {
		return nil, ErrSandbox
	}
	if s.Envelope != nil {
		o := off.Envelope
		if o == nil || s.Envelope.MaxSpeedMMS > o.MaxSpeedMMS || s.Envelope.MaxForceN > o.MaxForceN || s.Envelope.Zone != o.Zone {
			return nil, ErrSandbox
		}
	}
	if len(p.Requesters) > 0 && !in(p.Requesters, s.Requester) {
		return nil, ErrRequester
	}
	if now.Add(skew).UnixMilli() < s.IssuedAt {
		return nil, ErrNotYet
	}
	if now.UnixMilli() >= s.NotAfter {
		return nil, ErrExpired
	}
	maxAge := p.RevocationsMaxAge
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	// SECURITY: fail closed when the owner requires a fresh list (CWE-636); any list held is always applied.
	if p.RequireRevocations && (rev == nil || now.Sub(rev.IssuedAt) > maxAge) {
		return nil, ErrRevocations
	}
	if rev != nil && (rev.scopes[s.ID] || rev.keys[s.Requester]) {
		return nil, ErrRevoked
	}
	lease := time.Duration(s.LeaseS) * time.Second
	ss := &Session{scope: *s, leaseLen: lease, rev: rev}
	ss.leaseEnd = minTime(now.Add(lease), time.UnixMilli(s.NotAfter))
	return ss, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Session is an admitted scope with its lease and step budget. Not safe for concurrent use: one executor owns it.
type Session struct {
	scope    Scope
	leaseLen time.Duration
	leaseEnd time.Time
	steps    int
	stopped  bool
	rev      *Revocations
}

// Renew extends the lease by its length from now (heartbeat), never past the scope's end. A lapsed lease cannot be
// renewed: the session is over (dead-man stop).
func (ss *Session) Renew(now time.Time) error {
	if ss.stopped || !now.Before(ss.leaseEnd) {
		ss.stopped = true
		return ErrLease
	}
	ss.leaseEnd = minTime(now.Add(ss.leaseLen), time.UnixMilli(ss.scope.NotAfter))
	return nil
}

// Revoke applies a newer revocation list to a live session; a revoked scope stops at once.
func (ss *Session) Revoke(r *Revocations) {
	if r != nil && (r.scopes[ss.scope.ID] || r.keys[ss.scope.Requester]) {
		ss.stopped = true
	}
}

// Step is one action the executor is about to take. Reversibility is the executor's own classification (from the
// saga journal / affordance manual), never the requester's.
type Step struct {
	Intent        string
	App           string
	Reversibility string
	Handles       []string
}

// Check admits one step, spending one from the budget when it passes.
//
// Security: point 4-5 of the package comment; an unknown reversibility counts as irreversible (fail closed).
func (ss *Session) Check(st Step, now time.Time) error {
	// The time checks live in Alive so that a watcher between steps and the step check can never disagree.
	if err := ss.Alive(now); err != nil {
		return err
	}
	if !in(ss.scope.Intents, st.Intent) {
		return ErrIntent
	}
	if !in(ss.scope.Apps, st.App) {
		return ErrAppNotAllowed
	}
	switch st.Reversibility {
	case Undoable:
	case Compensable:
		if ss.scope.MaxReversible == Undoable {
			return ErrReversibility
		}
	default:
		// SECURITY: irreversible or unclassified steps are never done by remote hands (ENW-12, CWE-636).
		return ErrIrreversible
	}
	for _, h := range st.Handles {
		if !in(ss.scope.VaultHandles, h) {
			return ErrHandle
		}
	}
	if ss.steps >= ss.scope.MaxSteps {
		return ErrBudget
	}
	ss.steps++
	return nil
}

// Alive reports whether the session could still take a step at now, without taking one: nil, ErrLease when the
// lease has lapsed (or the session was stopped before) or ErrExpired when the scope has ended. Either error ends the
// session for good, exactly as in Check. Nothing is spent from the step budget.
//
// It exists for whoever watches a session between two steps (embodiedhands, watch.go): a task that is paused or in
// the middle of a long step can then be ended at the moment its lease lapses instead of at the next step.
//
// Security: the same two time checks as Check, in the same order, so a watcher can never see a session as alive
// that Check would refuse on time grounds (dead-man stop, CWE-613).
func (ss *Session) Alive(now time.Time) error {
	if ss.stopped || !now.Before(ss.leaseEnd) {
		ss.stopped = true
		return ErrLease
	}
	if now.UnixMilli() >= ss.scope.NotAfter {
		ss.stopped = true
		return ErrExpired
	}
	return nil
}

// Stopped reports whether the session has ended (lease lapsed, expired or revoked).
func (ss *Session) Stopped() bool { return ss.stopped }

// Scope returns a copy of the admitted scope.
func (ss *Session) Scope() Scope { return ss.scope }
