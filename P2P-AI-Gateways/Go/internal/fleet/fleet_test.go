package fleet

// fleet_test.go — tests for SHP-N1 (fleet.go): genesis and membership rules, forged / tampered / reordered /
// replayed / cross-fleet ops refused, removals win across branches and void the removed device's unseen ops,
// removals travel first (batch order, reserved slots), label allow-list, deterministic and commutative merge, bounds.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

type dev struct {
	priv ed25519.PrivateKey
	pub  string
}

func newDev(t *testing.T) dev {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return dev{priv, hex.EncodeToString(pub)}
}

// op builds and signs an op on parent (nil = genesis).
func op(signer dev, parent *Op, kind, device, label string) Op {
	o := Op{V: Version, Kind: kind, Device: device, Label: label, IssuedAt: now.Unix(), Prev: zeroHash}
	if parent != nil {
		o.Seq, o.Prev = parent.Seq+1, parent.Hash()
	}
	return Sign(o, signer.priv)
}

func mustAdd(t *testing.T, l *Log, o Op) {
	t.Helper()
	if st, err := l.Add(o, now); err != nil || st != Accepted {
		t.Fatalf("add %s: %v %v", o.Kind, st, err)
	}
}

func wantErr(t *testing.T, l *Log, o Op, code string) {
	t.Helper()
	if _, err := l.Add(o, now); ErrCode(err) != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func members(s State) []string {
	out := []string{}
	for _, m := range s.Members {
		out = append(out, m.Device)
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestGenesisAndBasicMembership(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	l := New()
	// Genesis must be self-add by its signer.
	wantErr(t, l, op(a, nil, KindAdd, b.pub, ""), "bad_genesis")
	g := op(a, nil, KindAdd, a.pub, "work")
	mustAdd(t, l, g)
	if l.ID() != g.Hash() {
		t.Fatal("fleet id is the genesis hash")
	}
	addB := op(a, &g, KindAdd, b.pub, "personal")
	mustAdd(t, l, addB)
	// A non-member cannot sign.
	wantErr(t, l, op(c, &addB, KindAdd, c.pub, ""), "not_member")
	// Already member.
	wantErr(t, l, op(b, &addB, KindAdd, a.pub, ""), "already_member")
	lab := op(b, &addB, KindLabel, a.pub, "home")
	mustAdd(t, l, lab)
	s := l.State()
	if len(s.Members) != 2 || s.HeadSeq != 2 || s.Locked {
		t.Fatalf("state %+v", s)
	}
	for _, m := range s.Members {
		if m.Device == a.pub && m.Label != "home" {
			t.Fatalf("label not applied: %+v", m)
		}
		if m.ID != DeviceID(m.Device) || len(m.ID) != 40 {
			t.Fatal("device id")
		}
	}
	// Duplicate (replay of the identical op) is a no-op.
	if st, err := l.Add(lab, now); err != nil || st != Duplicate {
		t.Fatalf("duplicate: %v %v", st, err)
	}
	// Second genesis (another fleet) is refused.
	wantErr(t, l, op(c, nil, KindAdd, c.pub, ""), "other_fleet")
}

func TestForgedTamperedReorderedRefused(t *testing.T) {
	a, b, x := newDev(t), newDev(t), newDev(t)
	l := New()
	g := op(a, nil, KindAdd, a.pub, "")
	mustAdd(t, l, g)
	// Forged: x claims to be a (signer field a, signed by x).
	f := Op{V: Version, Seq: 1, Prev: g.Hash(), Kind: KindAdd, Device: x.pub, IssuedAt: now.Unix()}
	f = Sign(f, x.priv)
	f.Signer = a.pub
	wantErr(t, l, f, "bad_signature")
	// Tampered: a's valid op with the device changed.
	ok := op(a, &g, KindAdd, b.pub, "")
	tam := ok
	tam.Device = x.pub
	wantErr(t, l, tam, "bad_signature")
	tam = ok
	tam.Label = "work"
	wantErr(t, l, tam, "bad_signature")
	// Reordered: child before parent is unknown_parent; wrong seq is refused.
	child := op(b, &ok, KindLabel, b.pub, "lab")
	wantErr(t, l, child, "unknown_parent")
	bad := Op{V: Version, Seq: 5, Prev: g.Hash(), Kind: KindAdd, Device: b.pub, IssuedAt: now.Unix()}
	wantErr(t, l, Sign(bad, a.priv), "bad_seq")
	mustAdd(t, l, ok)
	mustAdd(t, l, child)
	// Cross-fleet replay: an op of another fleet names a prev this log never had.
	l2 := New()
	g2 := op(x, nil, KindAdd, x.pub, "")
	mustAdd(t, l2, g2)
	foreign := op(x, &g2, KindAdd, b.pub, "")
	wantErr(t, l, foreign, "unknown_parent")
}

func TestFormatAllowLists(t *testing.T) {
	a := newDev(t)
	g := op(a, nil, KindAdd, a.pub, "")
	cases := map[string]func(o *Op){
		"bad_format": func(o *Op) { o.V = 2 },
		"bad_label":  func(o *Op) { o.Label = "secret-lab" },
		"bad_time":   func(o *Op) { o.IssuedAt = now.Add(time.Hour).Unix() },
	}
	for code, mut := range cases {
		o := g
		mut(&o)
		o = Sign(o, a.priv)
		if err := o.CheckForm(now); ErrCode(err) != code {
			t.Fatalf("%s: got %v", code, err)
		}
	}
	up := g
	up.Device = strings.ToUpper(up.Device)
	if err := Sign(up, a.priv).CheckForm(now); ErrCode(err) != "bad_format" {
		t.Fatalf("uppercase hex must be refused: %v", err)
	}
	k := g
	k.Kind = "promote"
	if err := Sign(k, a.priv).CheckForm(now); ErrCode(err) != "bad_format" {
		t.Fatal("unknown kind")
	}
	rm := op(a, &g, KindRemove, a.pub, "")
	rm.Label = "work"
	if err := Sign(rm, a.priv).CheckForm(now); ErrCode(err) != "bad_format" {
		t.Fatal("remove with label")
	}
}

func TestRemovedDeviceCannotSignOrReturn(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	l := New()
	g := op(a, nil, KindAdd, a.pub, "")
	mustAdd(t, l, g)
	ab := op(a, &g, KindAdd, b.pub, "")
	mustAdd(t, l, ab)
	rb := op(a, &ab, KindRemove, b.pub, "")
	mustAdd(t, l, rb)
	wantErr(t, l, op(b, &rb, KindAdd, c.pub, ""), "not_member")
	wantErr(t, l, op(a, &rb, KindAdd, b.pub, ""), "removed_device")
	// The last member cannot remove itself.
	wantErr(t, l, op(a, &rb, KindRemove, a.pub, ""), "last_member")
	s := l.State()
	if !reflect.DeepEqual(members(s), []string{a.pub}) || !has(s.Removed, b.pub) {
		t.Fatalf("state %+v", s)
	}
}

// A stolen laptop (t) keeps appending while the owner's phone (p) is away; the phone's remove, signed on the older
// head it saw, still wins and voids everything the thief did after that point.
func TestRemovalsWinAcrossBranches(t *testing.T) {
	p, lap, evil, evil2 := newDev(t), newDev(t), newDev(t), newDev(t)
	l := New()
	g := op(p, nil, KindAdd, p.pub, "personal")
	mustAdd(t, l, g)
	al := op(p, &g, KindAdd, lap.pub, "work")
	mustAdd(t, l, al)
	// Thief branch (longer, so it is the main chain).
	t1 := op(lap, &al, KindAdd, evil.pub, "work")
	mustAdd(t, l, t1)
	t2 := op(evil, &t1, KindAdd, evil2.pub, "")
	mustAdd(t, l, t2)
	t3 := op(evil2, &t2, KindLabel, evil2.pub, "home")
	mustAdd(t, l, t3)
	if s := l.State(); len(s.Members) != 4 {
		t.Fatalf("before removal: %+v", s)
	}
	// The phone removes the laptop on the head it saw (al): a fork at seq 2.
	rm := op(p, &al, KindRemove, lap.pub, "")
	mustAdd(t, l, rm)
	s := l.State()
	if s.Head != t3.Hash() {
		t.Fatal("deepest branch stays the main chain")
	}
	if !reflect.DeepEqual(members(s), []string{p.pub}) {
		t.Fatalf("removal must win and void the thief's later ops: %+v", s)
	}
	if s.Voided != 3 || s.Branches != 2 || !has(s.Removed, lap.pub) {
		t.Fatalf("voided/branches: %+v", s)
	}
	if !l.IsRemoved(lap.pub) || l.IsRemoved(p.pub) {
		t.Fatal("IsRemoved")
	}
}

// Ops the remover had seen stay valid.
func TestRemovalKeepsSeenOps(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	l := New()
	g := op(a, nil, KindAdd, a.pub, "")
	mustAdd(t, l, g)
	ab := op(a, &g, KindAdd, b.pub, "")
	mustAdd(t, l, ab)
	bc := op(b, &ab, KindAdd, c.pub, "lab") // signed by b before b's removal, seen by a
	mustAdd(t, l, bc)
	rb := op(a, &bc, KindRemove, b.pub, "")
	mustAdd(t, l, rb)
	s := l.State()
	if !reflect.DeepEqual(len(s.Members), 2) || !has(members(s), c.pub) || s.Voided != 0 {
		t.Fatalf("seen op must stay: %+v", s)
	}
}

// Mutual removal on two branches leaves the fleet locked (fail closed).
func TestMutualRemovalLocks(t *testing.T) {
	a, b := newDev(t), newDev(t)
	l := New()
	g := op(a, nil, KindAdd, a.pub, "")
	mustAdd(t, l, g)
	ab := op(a, &g, KindAdd, b.pub, "")
	mustAdd(t, l, ab)
	mustAdd(t, l, op(a, &ab, KindRemove, b.pub, ""))
	mustAdd(t, l, op(b, &ab, KindRemove, a.pub, ""))
	if s := l.State(); !s.Locked || len(s.Members) != 0 || len(s.Removed) != 2 {
		t.Fatalf("want locked: %+v", s)
	}
}

func TestBatchOrderFreeAndRemovesFirst(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	g := op(a, nil, KindAdd, a.pub, "")
	ab := op(a, &g, KindAdd, b.pub, "")
	ac := op(a, &ab, KindAdd, c.pub, "")
	rb := op(a, &ac, KindRemove, b.pub, "")
	l := New()
	// Reversed order, with a garbage op in the middle.
	junk := ac
	junk.Sig = strings.Repeat("0", 128)
	out := l.AddBatch([]Op{rb, ac, junk, ab, g}, now, nil)
	for i, o := range out {
		want := Accepted
		if i == 2 {
			want = "rejected"
		}
		if o.Status != want {
			t.Fatalf("op %d: %+v", i, o)
		}
	}
	if out[2].Reason != "bad_signature" {
		t.Fatalf("junk reason %q", out[2].Reason)
	}
	// Carrier policy hook rejects.
	l2 := New()
	out = l2.AddBatch([]Op{g, ab}, now, func(o Op) error {
		if o.Seq == 1 {
			return fail("signer_removed", "x")
		}
		return nil
	})
	if out[0].Status != Accepted || out[1].Reason != "signer_removed" {
		t.Fatalf("policy: %+v", out)
	}
	big := make([]Op, MaxBatch+1)
	out = New().AddBatch(big, now, nil)
	if out[MaxBatch].Reason != "batch_too_large" {
		t.Fatal("batch bound")
	}
}

func TestMergeDeterministicAndCommutative(t *testing.T) {
	a, b, c, d := newDev(t), newDev(t), newDev(t), newDev(t)
	g := op(a, nil, KindAdd, a.pub, "")
	ab := op(a, &g, KindAdd, b.pub, "")
	ac := op(a, &ab, KindAdd, c.pub, "work") // branch 1
	bd := op(b, &ab, KindAdd, d.pub, "home") // branch 2 (same seq)
	rc := op(b, &bd, KindRemove, c.pub, "")  // removal on branch 2 of a device added on branch 1? c unknown there
	x, y := New(), New()
	for _, o := range []Op{g, ab, ac} {
		mustAdd(t, x, o)
	}
	for _, o := range []Op{g, ab, bd} {
		mustAdd(t, y, o)
	}
	wantErr(t, y, rc, "not_a_member") // path-local: c was never added on branch 2
	ra := op(b, &bd, KindRemove, a.pub, "")
	mustAdd(t, y, ra)
	m1, err1 := Merge(x, y, now)
	m2, err2 := Merge(y, x, now)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if !reflect.DeepEqual(m1.Ops(), m2.Ops()) || !reflect.DeepEqual(m1.State(), m2.State()) {
		t.Fatal("merge must be commutative")
	}
	s := m1.State()
	if has(members(s), a.pub) || !has(s.Removed, a.pub) {
		t.Fatalf("removal from the other branch must win: %+v", s)
	}
	other := New()
	mustAdd(t, other, op(d, nil, KindAdd, d.pub, ""))
	if _, err := Merge(x, other, now); ErrCode(err) != "other_fleet" {
		t.Fatal("different fleets must not merge")
	}
	// Ops() lists parents first, so it rebuilds the same log.
	re := New()
	for _, o := range m1.Ops() {
		mustAdd(t, re, o)
	}
	if !reflect.DeepEqual(re.State(), s) {
		t.Fatal("replay of Ops() must give the same state")
	}
}

func TestBoundsAndRemoveReserve(t *testing.T) {
	devs := []dev{newDev(t), newDev(t)}
	l := New()
	g := op(devs[0], nil, KindAdd, devs[0].pub, "")
	mustAdd(t, l, g)
	ab := op(devs[0], &g, KindAdd, devs[1].pub, "")
	mustAdd(t, l, ab)
	head := ab
	labels := []string{"work", "home"}
	for l.Len() < MaxOps-RemoveReserve {
		o := op(devs[0], &head, KindLabel, devs[0].pub, labels[l.Len()%2])
		mustAdd(t, l, o)
		head = o
	}
	wantErr(t, l, op(devs[0], &head, KindLabel, devs[0].pub, "lab"), "full")
	// A remove still fits (rule 4).
	mustAdd(t, l, op(devs[0], &head, KindRemove, devs[1].pub, ""))
}

func TestTipsBound(t *testing.T) {
	a := newDev(t)
	l := New()
	g := op(a, nil, KindAdd, a.pub, "")
	mustAdd(t, l, g)
	n := 0
	for i := 0; ; i++ {
		o := Op{V: Version, Seq: 1, Prev: g.Hash(), Kind: KindLabel, Device: a.pub, Label: Labels[i%len(Labels)],
			IssuedAt: now.Unix() - int64(i)}
		_, err := l.Add(Sign(o, a.priv), now)
		if err != nil {
			if ErrCode(err) != "too_many_branches" {
				t.Fatal(err)
			}
			break
		}
		n++
	}
	if n != MaxTips {
		t.Fatalf("tips %d", n)
	}
}

// RemovalOps is every remove with its ancestors and nothing else, verifies alone, and already gives the cut.
func TestRemovalOpsVerifyAlone(t *testing.T) {
	phone, laptop, tablet, evil := newDev(t), newDev(t), newDev(t), newDev(t)
	l := New()
	g := op(phone, nil, KindAdd, phone.pub, "mobile")
	al := op(phone, &g, KindAdd, laptop.pub, "work")
	at := op(phone, &al, KindAdd, tablet.pub, "home")
	stolen := op(laptop, &at, KindAdd, evil.pub, "") // the thief's branch
	rm := op(phone, &at, KindRemove, laptop.pub, "") // the removal, on the head the phone knew
	lab := op(tablet, &rm, KindLabel, tablet.pub, "lab")
	for _, o := range []Op{g, al, at} {
		mustAdd(t, l, o)
	}
	if len(l.RemovalOps()) != 0 {
		t.Fatal("no remove yet: nothing travels first")
	}
	for _, o := range []Op{stolen, rm, lab} {
		mustAdd(t, l, o)
	}
	first := l.RemovalOps()
	if len(first) != 4 || first[0].Hash() != g.Hash() || first[3].Hash() != rm.Hash() {
		t.Fatalf("want genesis..remove (4 ops), got %d", len(first))
	}
	alone := New()
	for _, o := range first {
		mustAdd(t, alone, o)
	}
	st := alone.State()
	if !alone.IsRemoved(laptop.pub) || len(st.Members) != 2 || has(members(st), laptop.pub) || has(members(st), evil.pub) {
		t.Fatalf("the removal part alone must cut the laptop off: %+v", st)
	}
}
