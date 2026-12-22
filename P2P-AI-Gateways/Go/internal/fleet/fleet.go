// Package fleet is SHP-N1 "My fleet: a signed membership log" (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md section 4.7;
// feature page docs/features/fleet-membership-log.md). Concept from Sheprd (Apache-2.0, credited in CREDITS.md); this
// is a clean-room design and no code was copied.
//
// Purpose: one person's machines and phones ("devices") keep a shared list of which devices belong to them. Each
// device has an Ed25519 key (on a node it is the node identity key; the device id is the first 40 hex characters of
// SHA-256 of the public key, the same rule as a node peer id). Devices sign three kinds of operations:
//
//	add    a new device joins (optionally with a label)
//	remove a device leaves for good (lost, stolen, retired)
//	label  a member's label changes (work, personal, ...); every fleet view can filter by it
//
// Every op names the SHA-256 hash of the op before it (prev) and its position (seq). The first op (genesis, seq 0) is
// the owner's first device adding itself; its hash is the fleet id. Whoever carries the log (gateway, relay, LAN peer)
// can hold ops back, but cannot forge one (Ed25519 signature), change one (the hash covers every field and the
// signature), reorder or splice ops (prev chain and seq), or move an op into another fleet (the chain ends at that
// fleet's genesis).
//
// Rules, precisely (these are the whole semantics; docs/features/fleet-membership-log.md has a diagram):
//
//  1. Path-local validity. An op is accepted only when its parent (prev) is already in the log and, replaying the
//     path genesis..parent: the signer is a member; for add the device is neither a member nor ever removed on that
//     path, and the fleet stays at most MaxMembers; for remove the device is a member and at least one other member
//     stays on that path; for label the device is a member. Labels come from an allow-list (Labels).
//  2. Forks are kept. Two devices that were apart may each append at the same seq. Both ops are kept (a tree), up to
//     MaxTips open branches. The main chain is the deepest branch; equal depth is settled by the smaller tip hash.
//     Only the main chain's add and label ops take effect; a device whose add or label lost the fork signs it again
//     on the new head.
//  3. Removals win. Every remove op in the log counts, on any branch, the moment it is in the log. A removed device
//     is never a member again (a new key must be added instead), and every op the removed device signed that the
//     remover had not seen (an op that is not an ancestor of the remove op) is void: its effect is skipped, and so is
//     everything signed by a device that only a void op added. So a stolen laptop is cut off as soon as one remove
//     reaches the carrier, even if the thief kept appending ops while the other devices were away.
//  4. Removals travel first. A remove op needs only its parent; carriers process removes before other ops of a batch,
//     and keep RemoveReserve slots free for removes when the log is otherwise full.
//
// Limitations (honest): any member key can remove any other member, so a thief holding a member key can remove the
// owner's other devices; when removals on two branches remove each other's signers the fleet ends "locked" (no
// members) and the owner starts a new fleet from a device they trust. A carrier can always withhold ops (delay); it
// cannot make the log say anything that was not signed. This package is pure (no I/O, no clock of its own) and is not
// safe for concurrent use: callers hold their own lock.
//
// Security controls: CWE-347 (Ed25519 verification of every op before it is stored), CWE-345 / CWE-924 (SHA-256 hash
// chain: no reordering, splicing or cross-fleet replay), CWE-294 (an identical op is a no-op; a re-signed copy is a
// different op that must still pass rule 1), CWE-20 (strict allow-lists: lowercase hex of exact lengths, op kinds,
// labels, version, seq range, issued_at bounds), CWE-400 / CWE-770 (MaxOps, MaxMembers, MaxTips, MaxBatch), NIST
// SC-13 (approved algorithms: Ed25519 per FIPS 186-5, SHA-256 per FIPS 180-4), NIST AC-2 (account membership is
// managed by signed, attributable operations), NIST AU-10 (non-repudiation: every op names and is signed by its
// signer).
//
// Two copies: the gateway (carrier) and the node (signer, p2pnode --fleet-op) are separate Go modules, so this file
// exists byte for byte in P2P-AI-Gateways/Go/internal/fleet and P2P-AI-Nodes/Go/internal/fleet. Edit the gateway's and
// copy it; the node module's copy_test.go fails when they differ, and both modules check the same signed bytes, hashes,
// states and refusals in testdata/fleet-log-vector.json (gateway module), so neither side can drift alone (NIST SI-7).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/hex, sort, strconv).
package fleet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"time"
)

const (
	// Version is the op format version; any other value is refused (CWE-20).
	Version = 1
	// Domain separates a fleet op signature from every other signature a node key makes (contributor binding,
	// attach auth, receipts), so a signature made for one purpose can never be replayed as a fleet op (CWE-347).
	Domain = "P2P-AI-FLEET-OP-v1"
	// MaxOps bounds one log (CWE-400). RemoveReserve of them are kept for remove ops only (rule 4).
	MaxOps        = 1024
	RemoveReserve = 64
	// MaxMembers bounds live members of one fleet.
	MaxMembers = 256
	// MaxTips bounds open branches (forks) of one log.
	MaxTips = 64
	// MaxBatch bounds the ops one AddBatch call takes.
	MaxBatch = 256
	// MaxClockSkew is how far in the future an op's issued_at may be.
	MaxClockSkew = 10 * time.Minute
	// minIssued is 2024-01-01T00:00:00Z: an op older than that is malformed.
	minIssued = 1704067200

	// Op kinds.
	KindAdd    = "add"
	KindRemove = "remove"
	KindLabel  = "label"
)

// Labels is the device label allow-list (CWE-20). The empty label means "no label".
var Labels = []string{"work", "personal", "home", "lab", "server", "mobile", "shared"}

// zeroHash is the prev of the genesis op (64 zeros).
const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Op is one signed membership operation. JSON names are the wire format of GET/POST /v1/fleet/log.
type Op struct {
	V        int    `json:"v"`               // always Version
	Seq      int    `json:"seq"`             // 0 for genesis, parent seq + 1 otherwise
	Prev     string `json:"prev"`            // hash of the parent op (64 lowercase hex); 64 zeros for genesis
	Kind     string `json:"op"`              // add | remove | label
	Device   string `json:"device"`          // subject device public key (64 lowercase hex, Ed25519)
	Label    string `json:"label,omitempty"` // add and label only; "" or one of Labels
	IssuedAt int64  `json:"issued_at"`       // Unix seconds, signer's clock
	Signer   string `json:"signer"`          // signer device public key (64 lowercase hex)
	Sig      string `json:"sig"`             // Ed25519 signature over SignedBytes (128 lowercase hex)
}

// Error is a rejection with a stable machine-readable code (shown to callers; never holds secrets).
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(code, msg string) error { return &Error{code, msg} }

// ErrCode returns the code of a fleet *Error, or "error".
func ErrCode(err error) string {
	var fe *Error
	if errors.As(err, &fe) {
		return fe.Code
	}
	return "error"
}

// isHex reports whether s is exactly n lowercase hex characters (CWE-20: one spelling per value, so the hash and
// the signature cover a canonical form).
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidLabel reports whether l is "" or in Labels.
func ValidLabel(l string) bool {
	if l == "" {
		return true
	}
	for _, a := range Labels {
		if l == a {
			return true
		}
	}
	return false
}

// DeviceID is the short id of a device public key (64 hex): the first 40 hex of SHA-256 of the key bytes, the same
// rule as a node peer id. It returns "" for a malformed key.
func DeviceID(pubHex string) string {
	b, err := hex.DecodeString(pubHex)
	if err != nil || len(b) != ed25519.PublicKeySize || !isHex(pubHex, 64) {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])[:40]
}

// SignedBytes is the exact message the signer signs: Domain and every field except Sig, joined by 0x00. All fields
// are allow-listed (hex, kind, label, decimal numbers), so none can contain 0x00 and the encoding is unambiguous.
func (o Op) SignedBytes() []byte {
	return []byte(Domain + "\x00" + strconv.Itoa(o.V) + "\x00" + strconv.Itoa(o.Seq) + "\x00" + o.Prev + "\x00" +
		o.Kind + "\x00" + o.Device + "\x00" + o.Label + "\x00" + strconv.FormatInt(o.IssuedAt, 10) + "\x00" + o.Signer)
}

// Hash is the op's id: SHA-256 over SignedBytes, 0x00 and the signature, as 64 lowercase hex. Covering the signature
// means a carrier cannot swap one valid signature for another without changing the id every child names.
func (o Op) Hash() string {
	h := sha256.New()
	h.Write(o.SignedBytes())
	h.Write([]byte{0})
	h.Write([]byte(o.Sig))
	return hex.EncodeToString(h.Sum(nil))
}

// Sign fills Signer and Sig of o with priv and returns it. Callers set every other field first.
func Sign(o Op, priv ed25519.PrivateKey) Op {
	o.Signer = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	o.Sig = hex.EncodeToString(ed25519.Sign(priv, o.SignedBytes()))
	return o
}

// CheckForm checks everything about one op that needs no other op: format allow-lists, bounds, the signature.
//
// Security: CWE-20 (allow-lists), CWE-347 (signature verified with crypto/ed25519 before anything trusts the op).
func (o Op) CheckForm(now time.Time) error {
	if !isHex(o.Sig, 128) {
		return fail("bad_format", "sig must be 128 lowercase hex characters")
	}
	if err := o.checkFields(now); err != nil {
		return err
	}
	pub, _ := hex.DecodeString(o.Signer)
	sig, _ := hex.DecodeString(o.Sig)
	// SECURITY: CWE-347; the op is untrusted until this check passes.
	if !ed25519.Verify(ed25519.PublicKey(pub), o.SignedBytes(), sig) {
		return fail("bad_signature", "signature does not verify")
	}
	return nil
}

// checkFields is CheckForm without the signature: every signed field against its allow-list and bounds (CWE-20).
func (o Op) checkFields(now time.Time) error {
	if o.V != Version {
		return fail("bad_format", "unsupported version")
	}
	if o.Seq < 0 || o.Seq >= MaxOps {
		return fail("bad_format", "seq out of range")
	}
	if !isHex(o.Prev, 64) || !isHex(o.Device, 64) || !isHex(o.Signer, 64) {
		return fail("bad_format", "prev, device and signer must be lowercase hex of the right length")
	}
	if (o.Seq == 0) != (o.Prev == zeroHash) {
		return fail("bad_format", "only the genesis op (seq 0) has the zero prev")
	}
	switch o.Kind {
	case KindAdd, KindLabel:
		if !ValidLabel(o.Label) {
			return fail("bad_label", "label is not in the allow-list")
		}
	case KindRemove:
		if o.Label != "" {
			return fail("bad_format", "remove carries no label")
		}
	default:
		return fail("bad_format", "op must be add, remove or label")
	}
	if o.IssuedAt < minIssued || o.IssuedAt > now.Add(MaxClockSkew).Unix() {
		return fail("bad_time", "issued_at is before 2024 or too far in the future")
	}
	if o.Seq == 0 && (o.Kind != KindAdd || o.Device != o.Signer) {
		return fail("bad_genesis", "the genesis op is the first device adding itself")
	}
	return nil
}

// Log is one fleet's ops, kept as a tree by hash (forks allowed, rule 2).
type Log struct {
	ops      map[string]Op
	children map[string]int // number of children per op hash (tips are ops with none)
	genesis  string
	removes  int
}

// New returns an empty log.
func New() *Log { return &Log{ops: map[string]Op{}, children: map[string]int{}} }

// Len is the number of ops.
func (l *Log) Len() int { return len(l.ops) }

// ID is the fleet id (genesis hash), or "" for an empty log.
func (l *Log) ID() string { return l.genesis }

// Has reports whether the op with hash h is in the log.
func (l *Log) Has(h string) bool { _, ok := l.ops[h]; return ok }

// path returns the ops from genesis to h (inclusive), oldest first.
func (l *Log) path(h string) []Op {
	var rev []Op
	for h != zeroHash {
		o, ok := l.ops[h]
		if !ok {
			break
		}
		rev = append(rev, o)
		h = o.Prev
	}
	out := make([]Op, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

// pathState replays a path with rule 1 and returns members (device -> label) and removed devices.
func pathState(p []Op) (map[string]string, map[string]bool) {
	mem, gone := map[string]string{}, map[string]bool{}
	for _, o := range p {
		switch o.Kind {
		case KindAdd:
			mem[o.Device] = o.Label
		case KindRemove:
			delete(mem, o.Device)
			gone[o.Device] = true
		case KindLabel:
			mem[o.Device] = o.Label
		}
	}
	return mem, gone
}

// Status of one op offered to the log.
const (
	Accepted  = "accepted"
	Duplicate = "duplicate"
)

// Add offers one op. It returns Accepted, Duplicate (the identical op is already in the log: CWE-294 replay is a
// no-op) or an *Error with a code. The log is unchanged on error (fail closed).
func (l *Log) Add(o Op, now time.Time) (string, error) { return l.add(o, now, RemoveReserve) }

// add is Add with the number of slots kept for removes: RemoveReserve for new ops, 0 when a device loads a log that a
// carrier or its own file already holds (the ops come sorted by seq then, so removes may sit before other ops).
func (l *Log) add(o Op, now time.Time, reserve int) (string, error) {
	if err := o.CheckForm(now); err != nil {
		return "", err
	}
	h := o.Hash()
	if l.Has(h) {
		return Duplicate, nil
	}
	if err := l.admit(o, reserve); err != nil {
		return "", err
	}
	l.ops[h] = o
	if o.Seq == 0 {
		l.genesis = h
		return Accepted, nil
	}
	l.children[o.Prev]++
	if o.Kind == KindRemove {
		l.removes++
	}
	return Accepted, nil
}

// CheckUnsigned reports whether o, complete but for its signature, would be accepted here once o.Signer signs it. A
// signer calls it before it shows the op to the person and signs. It never replaces Add: nothing is stored or trusted.
func (l *Log) CheckUnsigned(o Op, now time.Time) error {
	if err := o.checkFields(now); err != nil {
		return err
	}
	return l.admit(o, RemoveReserve)
}

// admit is rule 1 and the bounds for an op that passed checkFields; it changes nothing.
func (l *Log) admit(o Op, reserve int) error {
	// SECURITY (CWE-400): bounded log; the last RemoveReserve slots take removes only (rule 4).
	if len(l.ops) >= MaxOps || (o.Kind != KindRemove && len(l.ops) >= MaxOps-reserve) {
		return fail("full", "the fleet log is full")
	}
	if o.Seq == 0 {
		if l.genesis != "" {
			// SECURITY: one fleet per log; a genesis from another fleet is never mixed in (CWE-345).
			return fail("other_fleet", "this log already has a different genesis")
		}
		return nil
	}
	parent, ok := l.ops[o.Prev]
	if !ok {
		// SECURITY: an op is only judged against the exact history it names (no reordering, CWE-345).
		return fail("unknown_parent", "prev is not in this log (send the missing ops first)")
	}
	if o.Seq != parent.Seq+1 {
		return fail("bad_seq", "seq must be the parent's seq + 1")
	}
	if l.children[o.Prev] > 0 && l.tips() >= MaxTips {
		return fail("too_many_branches", "too many open branches")
	}
	mem, gone := pathState(l.path(o.Prev))
	if _, isMember := mem[o.Signer]; !isMember {
		// SECURITY: NIST AC-2; only a member on the op's own history may sign.
		return fail("not_member", "the signer is not a member at this point of the log")
	}
	switch o.Kind {
	case KindAdd:
		if _, isMember := mem[o.Device]; isMember {
			return fail("already_member", "the device is already a member")
		}
		if gone[o.Device] {
			// SECURITY: rule 3; a removed key never comes back.
			return fail("removed_device", "a removed device cannot be added again; use a new key")
		}
		if len(mem) >= MaxMembers {
			return fail("full", "the fleet has the most members allowed")
		}
	case KindRemove:
		if _, isMember := mem[o.Device]; !isMember {
			return fail("not_a_member", "the device to remove is not a member")
		}
		if len(mem) < 2 {
			return fail("last_member", "the last member cannot be removed; start a new fleet instead")
		}
	case KindLabel:
		if _, isMember := mem[o.Device]; !isMember {
			return fail("not_a_member", "the device to label is not a member")
		}
	}
	return nil
}

// tips counts ops with no children.
func (l *Log) tips() int {
	n := 0
	for h := range l.ops {
		if l.children[h] == 0 {
			n++
		}
	}
	return n
}

// Outcome is the result for one op of a batch.
type Outcome struct {
	Index  int    `json:"index"`
	Hash   string `json:"hash,omitempty"`
	Status string `json:"status"` // accepted | duplicate | rejected
	Reason string `json:"reason,omitempty"`
}

// AddBatch offers up to MaxBatch ops in any order: removes are tried first (rule 4), then the rest, and passes repeat
// while any op found its parent, so a batch need not be sorted. extra, when not nil, is a carrier policy run before
// each op (for example "the signer is already removed"); a non-nil error rejects that op.
func (l *Log) AddBatch(ops []Op, now time.Time, extra func(Op) error) []Outcome {
	out := make([]Outcome, len(ops))
	idx := make([]int, 0, len(ops))
	for i := range ops {
		out[i] = Outcome{Index: i, Status: "rejected"}
		if i >= MaxBatch {
			out[i].Reason = "batch_too_large"
			continue
		}
		idx = append(idx, i)
	}
	sort.SliceStable(idx, func(a, b int) bool {
		ra, rb := ops[idx[a]].Kind == KindRemove, ops[idx[b]].Kind == KindRemove
		if ra != rb {
			return ra
		}
		return ops[idx[a]].Seq < ops[idx[b]].Seq
	})
	pending := idx
	for len(pending) > 0 {
		var next []int
		progress := false
		for _, i := range pending {
			o := ops[i]
			if extra != nil {
				if err := extra(o); err != nil {
					out[i].Reason = ErrCode(err)
					continue
				}
			}
			st, err := l.Add(o, now)
			if err != nil {
				out[i].Reason = ErrCode(err)
				if out[i].Reason == "unknown_parent" {
					next = append(next, i)
				}
				continue
			}
			out[i] = Outcome{Index: i, Hash: o.Hash(), Status: st}
			progress = true
		}
		if !progress {
			break
		}
		pending = next
	}
	return out
}

// Ops returns every op sorted by seq, then hash: parents always come before children, so the list can be offered to
// another log (or AddBatch) as is, and two logs with the same ops list them the same way.
func (l *Log) Ops() []Op {
	out := make([]Op, 0, len(l.ops))
	for _, o := range l.ops {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].Hash() < out[j].Hash()
	})
	return out
}

// RemovalOps returns every remove op together with all of its ancestors, in Ops() order (parents first): the smallest
// part of the log that carries every removal and still verifies on its own, from the genesis up. Carriers offer it and
// devices fetch and apply it before the rest (rule 4: removals travel first). It is empty when nothing was removed.
//
// Security: it only selects ops; the receiver verifies each one like any other (CWE-345, CWE-347).
func (l *Log) RemovalOps() []Op {
	keep := map[string]bool{}
	if l.removes > 0 {
		for h, o := range l.ops {
			if o.Kind != KindRemove {
				continue
			}
			for h != zeroHash && !keep[h] {
				p, ok := l.ops[h]
				if !ok {
					break
				}
				keep[h] = true
				h = p.Prev
			}
		}
	}
	out := make([]Op, 0, len(keep))
	for _, o := range l.Ops() {
		if keep[o.Hash()] {
			out = append(out, o)
		}
	}
	return out
}

// Member is one live device of a fleet view.
type Member struct {
	Device string `json:"device"`          // public key (64 hex)
	ID     string `json:"id"`              // DeviceID
	Label  string `json:"label,omitempty"` // "" or one of Labels
}

// State is the effective membership (rules 2 and 3).
type State struct {
	FleetID  string   `json:"fleet_id"`
	Head     string   `json:"head"`     // tip of the main chain
	HeadSeq  int      `json:"head_seq"` // its seq
	Members  []Member `json:"members"`  // sorted by id
	Removed  []string `json:"removed"`  // removed device public keys, sorted
	Locked   bool     `json:"locked"`   // a fleet exists but has no member left
	Ops      int      `json:"ops"`
	Branches int      `json:"branches"` // open tips
	Voided   int      `json:"voided"`   // main-chain ops skipped by rule 3
}

// isAncestor reports whether a is h or an ancestor of h.
func (l *Log) isAncestor(a, h string) bool {
	ao, ok := l.ops[a]
	if !ok {
		return false
	}
	for h != zeroHash {
		o, ok := l.ops[h]
		if !ok || o.Seq < ao.Seq {
			return false
		}
		if h == a {
			return true
		}
		h = o.Prev
	}
	return false
}

// State computes the effective membership. It is a pure function of the set of ops, so every replica holding the
// same ops shows the same fleet, whatever order the ops arrived in.
func (l *Log) State() State {
	st := State{FleetID: l.genesis, Ops: len(l.ops), Members: []Member{}, Removed: []string{}}
	if l.genesis == "" {
		return st
	}
	// Rule 2: main chain = deepest tip, then smallest hash.
	for h, o := range l.ops {
		if l.children[h] != 0 {
			continue
		}
		st.Branches++
		if st.Head == "" || o.Seq > st.HeadSeq || (o.Seq == st.HeadSeq && h < st.Head) {
			st.Head, st.HeadSeq = h, o.Seq
		}
	}
	// Rule 3: every remove on any branch counts.
	removedBy := map[string][]string{} // device -> hashes of remove ops naming it
	for h, o := range l.ops {
		if o.Kind == KindRemove {
			removedBy[o.Device] = append(removedBy[o.Device], h)
		}
	}
	voided := func(h string, o Op) bool {
		for _, r := range removedBy[o.Signer] {
			if !l.isAncestor(h, r) {
				return true // SECURITY: the remover never saw this op of the removed device
			}
		}
		return false
	}
	mem := map[string]string{}
	for _, o := range l.path(st.Head) {
		h := o.Hash()
		if o.Seq > 0 {
			if _, isMember := mem[o.Signer]; !isMember || voided(h, o) {
				st.Voided++
				continue
			}
		}
		switch o.Kind {
		case KindAdd:
			// A device removed somewhere is still a member here until the end of the replay, so the ops it signed
			// that its remover had seen keep their effect; it is taken out below (rule 3).
			mem[o.Device] = o.Label
		case KindRemove:
			delete(mem, o.Device)
		case KindLabel:
			if _, isMember := mem[o.Device]; isMember {
				mem[o.Device] = o.Label
			}
		}
	}
	for d := range removedBy {
		delete(mem, d)
		st.Removed = append(st.Removed, d)
	}
	sort.Strings(st.Removed)
	for d, lab := range mem {
		st.Members = append(st.Members, Member{Device: d, ID: DeviceID(d), Label: lab})
	}
	sort.Slice(st.Members, func(i, j int) bool { return st.Members[i].ID < st.Members[j].ID })
	st.Locked = len(st.Members) == 0
	return st
}

// IsRemoved reports whether device has been removed on any branch (rule 3).
func (l *Log) IsRemoved(device string) bool {
	if l.removes == 0 {
		return false
	}
	for _, o := range l.ops {
		if o.Kind == KindRemove && o.Device == device {
			return true
		}
	}
	return false
}

// Merge returns a new log holding every op of a and b that passes rule 1 (ops are re-checked, never trusted because
// they were in a log). It is deterministic and commutative: ops are offered in Ops() order (seq, then hash), so
// Merge(a, b) and Merge(b, a) hold the same ops and show the same State. Logs of different fleets do not merge.
func Merge(a, b *Log, now time.Time) (*Log, error) {
	if a.genesis != "" && b.genesis != "" && a.genesis != b.genesis {
		return nil, fail("other_fleet", "the logs belong to different fleets")
	}
	all := map[string]Op{}
	for _, l := range []*Log{a, b} {
		for h, o := range l.ops {
			all[h] = o
		}
	}
	list := make([]Op, 0, len(all))
	for _, o := range all {
		list = append(list, o)
	}
	// Removes first within a seq keeps rule 4 when the merged log reaches MaxOps.
	sort.Slice(list, func(i, j int) bool {
		if list[i].Seq != list[j].Seq {
			return list[i].Seq < list[j].Seq
		}
		ri, rj := list[i].Kind == KindRemove, list[j].Kind == KindRemove
		if ri != rj {
			return ri
		}
		return list[i].Hash() < list[j].Hash()
	})
	m := New()
	for _, o := range list {
		_, _ = m.Add(o, now) // an op that fails rule 1 here (for example over a bound) is left out
	}
	return m, nil
}
