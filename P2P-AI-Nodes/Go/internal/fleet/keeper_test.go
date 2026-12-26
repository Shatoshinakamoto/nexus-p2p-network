package fleet

// keeper_test.go -- this device's own copy of the fleet log (keeper.go, SHP-N1 "every machine keeps the log"), with
// real Ed25519 keys made in the tests: catch-up, removals first, forged / reordered / truncated / oversized offers,
// rollback, forks, two fleets never mixing, owner-only file rules and concurrent writers of the one file.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type kdev struct {
	priv ed25519.PrivateKey
	pub  string
}

func newKDev(t *testing.T) kdev {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return kdev{priv, hex.EncodeToString(pub)}
}

// kop signs one op by signer on parent (nil = genesis).
func kop(signer kdev, parent *Op, kind, device, label string) Op {
	o := Op{V: Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(), Prev: zeroHash}
	if parent != nil {
		o.Seq, o.Prev = parent.Seq+1, parent.Hash()
	}
	return Sign(o, signer.priv)
}

func newTestKeeper(t *testing.T, pin string) *Keeper {
	t.Helper()
	k, err := NewKeeper(filepath.Join(t.TempDir(), "fleet.json"), pin)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustTake(t *testing.T, k *Keeper, ops ...Op) (Taken, *Log) {
	t.Helper()
	tk, l, err := k.Take(ops, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tk, l
}

func isMember(s State, pub string) bool {
	for _, m := range s.Members {
		if m.Device == pub {
			return true
		}
	}
	return false
}

// story is one fleet: phone starts it, adds laptop and tablet, removes the laptop, then goes on.
type story struct {
	phone, laptop, tablet, watch kdev
	g, al, at, rm, lab, aw       Op
}

func newStory(t *testing.T) story {
	s := story{phone: newKDev(t), laptop: newKDev(t), tablet: newKDev(t), watch: newKDev(t)}
	s.g = kop(s.phone, nil, KindAdd, s.phone.pub, "mobile")
	s.al = kop(s.phone, &s.g, KindAdd, s.laptop.pub, "work")
	s.at = kop(s.phone, &s.al, KindAdd, s.tablet.pub, "home")
	s.rm = kop(s.phone, &s.at, KindRemove, s.laptop.pub, "")
	s.lab = kop(s.tablet, &s.rm, KindLabel, s.tablet.pub, "lab")
	s.aw = kop(s.phone, &s.lab, KindAdd, s.watch.pub, "personal")
	return s
}

func (s story) all() []Op { return []Op{s.g, s.al, s.at, s.rm, s.lab, s.aw} }

func TestKeeperCatchUpAfterOffline(t *testing.T) {
	s := newStory(t)
	k := newTestKeeper(t, s.g.Hash())
	// The device saw the first two ops, then was offline while four more were signed.
	if tk, _ := mustTake(t, k, s.g, s.al); tk.Added != 2 || tk.Refused != "" {
		t.Fatalf("first: %+v", tk)
	}
	// Catch-up, offered newest first: order of delivery is not the order of the log.
	tk, l := mustTake(t, k, s.aw, s.lab, s.rm, s.at, s.al, s.g)
	st := l.State()
	if tk.Added != 4 || tk.Refused != "" || len(tk.Removed) != 1 || tk.Removed[0] != DeviceID(s.laptop.pub) {
		t.Fatalf("catch-up: %+v", tk)
	}
	if st.HeadSeq != 5 || len(st.Members) != 3 || isMember(st, s.laptop.pub) || !isMember(st, s.watch.pub) {
		t.Fatalf("state: %+v", st)
	}
	// The file holds it: a fresh keeper of the same file sees the same fleet, and the same offer again is a no-op.
	k2, _ := NewKeeper(k.Path(), s.g.Hash())
	l2, err := k2.Load(time.Now())
	if err != nil || l2.Len() != 6 || l2.State().Head != st.Head {
		t.Fatalf("reload: %v", err)
	}
	if tk, _ := mustTake(t, k2, s.all()...); tk.Added != 0 || tk.Refused != "" || len(tk.Removed) != 0 {
		t.Fatalf("replay: %+v", tk)
	}
	if fi, err := os.Stat(k.Path()); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file mode: %v", err)
	}
}

// A removed device is cut off even when everything the remover signed afterwards is withheld, and even when the
// thief's own branch is longer than the branch with the removal.
func TestKeeperRemovedDeviceCutOffWhenLaterOpsWithheld(t *testing.T) {
	s := newStory(t)
	evil := newKDev(t)
	k := newTestKeeper(t, s.g.Hash())
	mustTake(t, k, s.g, s.al, s.at)
	// The thief (laptop) adds a device of its own and that device goes on: a longer branch than the removal's.
	t1 := kop(s.laptop, &s.at, KindAdd, evil.pub, "work")
	t2 := kop(evil, &t1, KindLabel, evil.pub, "home")
	t3 := kop(s.laptop, &t2, KindLabel, s.laptop.pub, "server")
	if _, l := mustTake(t, k, t1, t2, t3); !isMember(l.State(), evil.pub) {
		t.Fatal("before the removal the thief's add counts (the device cannot know better yet)")
	}
	// The carrier delivers the removal but withholds the remover's later ops (lab, aw).
	tk, l := mustTake(t, k, s.rm)
	st := l.State()
	if tk.Added != 1 || len(tk.Removed) != 1 || st.HeadSeq != 5 {
		t.Fatalf("take: %+v head %d", tk, st.HeadSeq)
	}
	if isMember(st, s.laptop.pub) || isMember(st, evil.pub) || len(st.Members) != 2 || !l.IsRemoved(s.laptop.pub) {
		t.Fatalf("the laptop and what it added after the removal's view must be out: %+v", st)
	}
}

func TestKeeperRemovalsFirstEvenWhenTheRestIsForged(t *testing.T) {
	s := newStory(t)
	k := newTestKeeper(t, s.g.Hash())
	mustTake(t, k, s.g, s.al)
	forged := s.lab
	forged.Label = "work" // a signed field changed in transit
	tk, l := mustTake(t, k, s.at, s.rm, forged, s.aw)
	if tk.Refused != RefusedForged {
		t.Fatalf("want forged, got %+v", tk)
	}
	// The removal and the op it stands on are stored; nothing else of the refused offer is.
	if tk.Added != 2 || !l.Has(s.rm.Hash()) || !l.Has(s.at.Hash()) || l.Has(s.aw.Hash()) || l.Has(forged.Hash()) {
		t.Fatalf("stored: %+v", tk)
	}
	if !l.IsRemoved(s.laptop.pub) || isMember(l.State(), s.laptop.pub) {
		t.Fatal("the removal must count")
	}
	// All or nothing for the rest: a good op (tablet's label) offered beside a forged one is not stored either.
	k2 := newTestKeeper(t, s.g.Hash())
	mustTake(t, k2, s.g, s.al)
	bad := s.at
	bad.Sig = strings.Repeat("0", 128)
	if tk, l := mustTake(t, k2, kop(s.phone, &s.al, KindLabel, s.laptop.pub, "lab"), bad); tk.Refused != RefusedForged || tk.Added != 0 || l.Len() != 2 {
		t.Fatalf("all or nothing: %+v", tk)
	}
}

func TestKeeperRefusesForgedReorderedTruncatedOversized(t *testing.T) {
	s := newStory(t)
	now := time.Now()
	base := func() *Keeper {
		k := newTestKeeper(t, s.g.Hash())
		mustTake(t, k, s.g, s.al)
		return k
	}
	// A carrier that renumbers or re-parents ops breaks their signatures.
	renum := s.at
	renum.Seq = 3
	reparent := s.at
	reparent.Prev = s.g.Hash()
	reparent.Seq = 1
	stranger := newKDev(t)
	// A member that signs a seq that is not its parent's + 1 (only a member key can make this one).
	skip := Op{V: Version, Kind: KindLabel, Device: s.phone.pub, Label: "home", IssuedAt: now.Unix(), Seq: 5, Prev: s.al.Hash()}
	skip = Sign(skip, s.phone.priv)
	future := Op{V: Version, Kind: KindLabel, Device: s.phone.pub, Label: "home", IssuedAt: now.Add(time.Hour).Unix(), Seq: 2, Prev: s.al.Hash()}
	future = Sign(future, s.phone.priv)
	for name, tc := range map[string]struct {
		ops  []Op
		word string
	}{
		"renumbered":         {[]Op{renum}, RefusedForged},
		"re-parented":        {[]Op{reparent}, RefusedForged},
		"signed by stranger": {[]Op{kop(stranger, &s.al, KindAdd, stranger.pub, "")}, RefusedRule},
		"removed returns":    {[]Op{s.at, s.rm, kop(s.phone, &s.rm, KindAdd, s.laptop.pub, "")}, RefusedRule},
		"member bad seq":     {[]Op{skip}, RefusedReordered},
		"hole in the chain":  {[]Op{s.lab, s.aw}, RefusedTruncated}, // at and rm dropped
		"middle dropped":     {[]Op{s.at, s.lab}, RefusedTruncated}, // rm dropped
		"clock":              {[]Op{future}, RefusedTime},
		"other genesis":      {[]Op{kop(stranger, nil, KindAdd, stranger.pub, "")}, RefusedOtherFleet},
	} {
		k := base()
		tk, l := mustTake(t, k, tc.ops...)
		if tk.Refused != tc.word {
			t.Errorf("%s: want %s, got %+v", name, tc.word, tk)
		}
		// Nothing but a verified removal chain is ever stored from a refused offer.
		for _, o := range l.Ops() {
			h := o.Hash()
			if h != s.g.Hash() && h != s.al.Hash() && h != s.at.Hash() && h != s.rm.Hash() {
				t.Errorf("%s: stored %s seq %d from a refused offer", name, o.Kind, o.Seq)
			}
		}
		if disk, err := k.Load(now); err != nil || disk.Len() != l.Len() {
			t.Errorf("%s: the file does not verify afterwards: %v", name, err)
		}
	}
	// Oversized: more ops than a log may have is refused before any op is read, even a removal.
	k := base()
	big := make([]Op, MaxOps+1)
	for i := range big {
		big[i] = s.rm
	}
	big[0] = s.at
	if tk, l := mustTake(t, k, big...); tk.Refused != RefusedOversized || l.Len() != 2 {
		t.Fatalf("oversized: %+v", tk)
	}
	// Wire level: too many bytes, cut JSON, an unknown field, too many ops.
	pad := `{"ops":[],"x":"` + strings.Repeat("a", MaxLogBytes) + `"}`
	one, _ := json.Marshal(s.g)
	many := `{"ops":[` + strings.Repeat(string(one)+",", MaxOps) + string(one) + `]}`
	for name, tc := range map[string]struct{ data, word string }{
		"bytes":         {pad, RefusedOversized},
		"cut":           {`{"ops":[{"v":1,"seq":0`, RefusedMalformed},
		"not a log":     {`{"error":{"code":"x"}}`, RefusedMalformed},
		"unknown field": {`{"ops":[{"v":1,"admin":true}]}`, RefusedMalformed},
		"ops":           {many, RefusedOversized},
	} {
		if ops, word := DecodeOps([]byte(tc.data)); word != tc.word || ops != nil {
			t.Errorf("decode %s: %q", name, word)
		}
	}
	if ops, word := DecodeOps([]byte(`{"object":"fleet.log","state":{"locked":true},"ops":[` + string(one) + `]}`)); word != "" || len(ops) != 1 {
		t.Fatalf("a carrier's answer with its own claims beside the ops must decode: %q", word)
	}
}

// The rollback rule: the file only ever gains ops, whatever is offered and whoever writes it.
func TestKeeperNeverRollsBack(t *testing.T) {
	s := newStory(t)
	now := time.Now()
	k := newTestKeeper(t, "")
	k.FirstUse = true
	mustTake(t, k, s.all()...)
	// A shorter log (a prefix), an empty one, and the log without its removal: nothing is lost.
	for name, offer := range map[string][]Op{"prefix": {s.g, s.al}, "empty": {}, "without the removal": {s.g, s.al, s.at}} {
		tk, l := mustTake(t, k, offer...)
		if tk.Added != 0 || tk.Refused != "" || l.Len() != 6 || !l.IsRemoved(s.laptop.pub) || l.State().HeadSeq != 5 {
			t.Fatalf("%s: %+v, %d ops", name, tk, l.Len())
		}
	}
	// A writer that would save fewer ops is refused and the file is unchanged.
	before, _ := os.ReadFile(k.Path())
	if _, err := k.Update(now, func(l *Log) error { *l = *New(); return nil }); err == nil {
		t.Fatal("a log that lost ops was saved")
	}
	short := New()
	_ = short.Absorb([]Op{s.g, s.al}, now)
	if _, err := k.Update(now, func(l *Log) error { *l = *short; return nil }); err == nil {
		t.Fatal("a shortened log was saved")
	}
	if after, _ := os.ReadFile(k.Path()); string(after) != string(before) {
		t.Fatal("the file changed")
	}
	// A file that was edited (one label changed) does not verify and is never believed or overwritten.
	edited := strings.Replace(string(before), `"label": "home"`, `"label": "work"`, 1)
	if edited == string(before) {
		t.Fatal("test setup: nothing edited")
	}
	if err := os.WriteFile(k.Path(), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(now); err == nil {
		t.Fatal("an edited file was believed")
	}
	if _, _, err := k.Take(s.all(), now); err == nil {
		t.Fatal("an edited file was written over instead of refused")
	}
}

// A program that reads the file again and again (remote hands, signals) refuses an older copy, whose ops all verify, and a
// deleted file, and goes on when the newest copy is back (CWE-294).
func TestKeeperFollowRefusesAnOlderCopy(t *testing.T) {
	s := newStory(t)
	now := time.Now()
	k := newTestKeeper(t, s.g.Hash())
	mustTake(t, k, s.g, s.al, s.at)
	if _, err := k.Follow(now); err != nil {
		t.Fatal(err)
	}
	older, _ := os.ReadFile(k.Path())
	mustTake(t, k, s.all()...)
	newest, _ := os.ReadFile(k.Path())
	if l, err := k.Follow(now); err != nil || !l.IsRemoved(s.laptop.pub) {
		t.Fatalf("a longer log was refused: %v", err)
	}
	put := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(k.Path(), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(older)
	if l, err := k.Load(now); err != nil || l.IsRemoved(s.laptop.pub) {
		t.Fatalf("test setup: the older copy has to verify by itself: %v", err)
	}
	for range 2 { // a refusal does not make the older copy the new memory
		if l, err := k.Follow(now); err == nil || l != nil {
			t.Fatal("an older copy was followed")
		}
	}
	if err := os.Remove(k.Path()); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Follow(now); err == nil {
		t.Fatal("a deleted file was followed")
	}
	put(newest)
	if _, err := k.Follow(now); err != nil {
		t.Fatalf("the newest copy is back: %v", err)
	}
}

// The fork rule is the library's (rules 2 and 3): a branch is stored beside what the device holds, nothing is
// dropped, the deepest branch decides add and label, every remove counts.
func TestKeeperForkRule(t *testing.T) {
	s := newStory(t)
	k := newTestKeeper(t, s.g.Hash())
	mustTake(t, k, s.g, s.al, s.at)
	mine := kop(s.tablet, &s.at, KindLabel, s.tablet.pub, "lab") // this device's own head, seq 3
	mustTake(t, k, mine)
	// The carrier offers another branch from the same parent, two ops longer. It is not a rollback: both are kept.
	b1 := kop(s.phone, &s.at, KindLabel, s.phone.pub, "personal")
	b2 := kop(s.phone, &b1, KindAdd, s.watch.pub, "")
	b3 := kop(s.phone, &b2, KindLabel, s.watch.pub, "mobile")
	tk, l := mustTake(t, k, b1, b2, b3)
	st := l.State()
	if tk.Refused != "" || tk.Added != 3 || !l.Has(mine.Hash()) || st.Branches != 2 || st.Head != b3.Hash() {
		t.Fatalf("fork: %+v %+v", tk, st)
	}
	// Rule 2: the deeper branch decides; the tablet's label on the shorter branch does not count until re-signed.
	for _, m := range st.Members {
		if m.Device == s.tablet.pub && m.Label != "home" {
			t.Fatalf("the losing branch's label took effect: %q", m.Label)
		}
	}
	// Rule 3: a removal on the shorter branch (now seq 4, the other branch's tip is seq 5) still counts.
	rm := kop(s.tablet, &mine, KindRemove, s.laptop.pub, "")
	if _, l := mustTake(t, k, rm); isMember(l.State(), s.laptop.pub) || l.State().Head != b3.Hash() {
		t.Fatal("a removal on a side branch must count and must not move the head")
	}
	// Bounds are not forgery: with every branch slot taken, one more branch is skipped, not refused.
	k2 := newTestKeeper(t, s.g.Hash())
	ops := []Op{s.g}
	for i := 0; i < MaxTips; i++ {
		o := Op{V: Version, Kind: KindLabel, Device: s.phone.pub, Label: Labels[i%len(Labels)], IssuedAt: time.Now().Unix() - int64(i), Seq: 1, Prev: s.g.Hash()}
		ops = append(ops, Sign(o, s.phone.priv))
	}
	if tk, _ := mustTake(t, k2, ops...); tk.Added != MaxTips+1 || tk.Refused != "" {
		t.Fatalf("fill branches: %+v", tk)
	}
	extra := Sign(Op{V: Version, Kind: KindLabel, Device: s.phone.pub, IssuedAt: time.Now().Unix() - 500, Seq: 1, Prev: s.g.Hash()}, s.phone.priv)
	child := kop(s.phone, &extra, KindLabel, s.phone.pub, "lab")
	if tk, _ := mustTake(t, k2, extra, child); tk.Refused != "" || tk.Skipped != 2 || tk.Added != 0 {
		t.Fatalf("over the branch bound: %+v", tk)
	}
}

func TestKeeperTwoFleetsNeverMix(t *testing.T) {
	a, b := newStory(t), newStory(t)
	// Pinned to A, empty file: B is refused whole, removals included.
	k := newTestKeeper(t, a.g.Hash())
	if tk, l := mustTake(t, k, b.all()...); tk.Refused != RefusedOtherFleet || l.Len() != 0 {
		t.Fatalf("pinned: %+v", tk)
	}
	mustTake(t, k, a.g, a.al)
	// Holding A: B's log, B's removal chain, and a mix of both are refused; A's own ops in the mix are not taken.
	for name, offer := range map[string][]Op{"whole": b.all(), "removal chain": {b.g, b.al, b.at, b.rm}, "mixed": append(a.all(), b.all()...)} {
		tk, l := mustTake(t, k, offer...)
		if tk.Refused != RefusedOtherFleet || tk.Added != 0 || l.Len() != 2 || l.ID() != a.g.Hash() {
			t.Fatalf("%s: %+v", name, tk)
		}
	}
	// B's ops without B's genesis have no parent here.
	if tk, l := mustTake(t, k, b.al, b.at, b.rm); tk.Refused != RefusedTruncated || l.Len() != 2 {
		t.Fatalf("no genesis: %+v", tk)
	}
	// Not pinned and empty: nothing is taken on trust unless a person asked (FirstUse); the file then pins itself.
	u := newTestKeeper(t, "")
	if tk, l := mustTake(t, u, a.all()...); tk.Refused != RefusedNotPinned || l.Len() != 0 {
		t.Fatalf("not pinned: %+v", tk)
	}
	if _, err := os.Stat(u.Path()); !os.IsNotExist(err) {
		t.Fatal("a refused first offer left a file")
	}
	u.FirstUse = true
	mustTake(t, u, a.all()...)
	if tk, l := mustTake(t, u, b.all()...); tk.Refused != RefusedOtherFleet || l.ID() != a.g.Hash() {
		t.Fatalf("own file as pin: %+v", tk)
	}
	// A file of another fleet under a pinned keeper is refused on load, and a bad pin is refused at once.
	other, _ := NewKeeper(u.Path(), b.g.Hash())
	if _, err := other.Load(time.Now()); err == nil {
		t.Fatal("a file of another fleet was loaded under a pin")
	}
	if _, err := NewKeeper(u.Path(), "ABC"); err == nil {
		t.Fatal("bad pin accepted")
	}
	if _, err := NewKeeper("", ""); err == nil {
		t.Fatal("empty path accepted")
	}
}

// Many writers of one file, each with its own keeper (as separate programs would have): no op is lost.
func TestKeeperConcurrentWriters(t *testing.T) {
	s := newStory(t)
	first := newTestKeeper(t, s.g.Hash())
	mustTake(t, first, s.g, s.al, s.at)
	const writers = 24
	ops := make([]Op, writers)
	for i := range ops {
		signer := []kdev{s.phone, s.laptop, s.tablet}[i%3]
		o := Op{V: Version, Kind: KindLabel, Device: signer.pub, Label: Labels[i%len(Labels)], IssuedAt: time.Now().Unix() - int64(i), Seq: 3, Prev: s.at.Hash()}
		ops[i] = Sign(o, signer.priv)
	}
	var wg sync.WaitGroup
	errs := make(chan string, writers*2)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(o Op) {
			defer wg.Done()
			k, err := NewKeeper(first.Path(), s.g.Hash())
			if err != nil {
				errs <- err.Error()
				return
			}
			tk, _, err := k.Take([]Op{o}, time.Now())
			if err != nil || tk.Added != 1 || tk.Refused != "" {
				errs <- "take failed"
			}
			if _, err := k.Load(time.Now()); err != nil { // a reader never sees half a file
				errs <- err.Error()
			}
		}(ops[i])
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	l, err := first.Load(time.Now())
	if err != nil || l.Len() != 3+writers {
		t.Fatalf("want %d ops, got %d (%v)", 3+writers, l.Len(), err)
	}
	for _, o := range ops {
		if !l.Has(o.Hash()) {
			t.Fatal("a writer's op was lost")
		}
	}
	// No temporary file is left behind.
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(first.Path()), ".fleet-log-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestKeeperFileRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes and links")
	}
	s := newStory(t)
	k := newTestKeeper(t, s.g.Hash())
	mustTake(t, k, s.g, s.al)
	now := time.Now()
	// Open to others: refused, for reading and for writing.
	if err := os.Chmod(k.Path(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(now); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("a file others can read was used: %v", err)
	}
	if _, _, err := k.Take([]Op{s.at}, now); err == nil {
		t.Fatal("a file others can read was written")
	}
	_ = os.Chmod(k.Path(), 0o600)
	// A link is not followed, even to a good file.
	link := filepath.Join(t.TempDir(), "fleet.json")
	if err := os.Symlink(k.Path(), link); err != nil {
		t.Fatal(err)
	}
	kl, _ := NewKeeper(link, s.g.Hash())
	if _, err := kl.Load(now); err == nil {
		t.Fatal("a link was followed")
	}
	// A directory is not a log.
	kd, _ := NewKeeper(t.TempDir(), "")
	if _, err := kd.Load(now); err == nil {
		t.Fatal("a directory was read")
	}
	// A file larger than a log may be is refused.
	huge := filepath.Join(t.TempDir(), "fleet.json")
	if err := os.WriteFile(huge, []byte(`{"ops":[],"x":"`+strings.Repeat("a", MaxLogBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	kh, _ := NewKeeper(huge, "")
	if _, err := kh.Load(now); err == nil {
		t.Fatal("an oversized file was read")
	}
}
