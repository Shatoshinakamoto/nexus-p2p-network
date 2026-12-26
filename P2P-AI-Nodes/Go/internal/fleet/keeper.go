package fleet

// keeper.go -- "every machine keeps the log" (SHP-N1, docs/features/fleet-membership-log.md section 2.3). Node module
// only: the rules are fleet.go, which is byte-identical in both modules; this file adds no rule of its own.
//
// Purpose: a Keeper is this device's own copy of its owner's fleet log in one file. Everything a carrier (gateway,
// another of the person's machines, a file carried by hand) offers goes through Take, which verifies every op with
// the library before it is stored, applies removals first, and only ever adds.
//
// What the keeper guarantees (each follows from fleet.go; none is a second rule):
//
//   - Never rolled back. The view is a pure function of the SET of ops (State), so "newer" means "more ops". The file
//     only ever gains ops: an offer that lacks ops this device holds is merely behind (the caller sends them), an
//     empty or shorter offer changes nothing, and Update refuses to save a log that lost an op it loaded.
//   - Forks (the fork rule, rule 2 and 3 of fleet.go). A verified op that names an older parent is not a rollback and
//     is not refused: it is stored as a branch beside what this device holds, and nothing this device holds is
//     dropped. Which add and label ops count is rule 2 (deepest branch, then smaller tip hash); every remove on any
//     branch counts (rule 3). A carrier cannot make a branch: every op on it needs a member's signature.
//   - Removals first (rule 4). Take first stores every remove whose ancestors are in the offer or already here, and
//     keeps them even when the rest of the same offer is refused: a remove that verifies is authentic whoever
//     carried it, and a carrier that forges the rest must not be able to delay the cut it was unable to hide.
//   - Refusals are whole and have fixed words. If any other op of an offer does not verify, none of the offer's
//     non-removal ops is stored, and Taken.Refused holds one word of the Refused* list.
//   - One fleet per file. With a pin (the fleet id), only that fleet's genesis is ever stored. Without a pin, a file
//     that already holds a fleet is its own pin. An empty file without a pin takes a first fleet only when the caller
//     set FirstUse (trust on first use: the person ran a sync by hand and was told to compare the id).
//
// Inputs / trust boundaries: ops from anywhere are untrusted until fleet.go verified them. The file is read back as
// untrusted too (every op verified again on each load), so a changed file is refused, not believed.
// Outputs: the file (public values only; still owner-only, because who belongs to a fleet is the person's business).
//
// Security controls: CWE-347 / CWE-345 (every op verified before it is stored; hash chain), CWE-294 (rollback and
// replay: add-only), CWE-362 / CWE-367 (an OS file lock around load-change-save, a unique temporary file, fsync and
// rename, so two writers never lose each other's ops and a reader never sees half a file), CWE-732 / CWE-59 (0600,
// regular file, never through a link, owned by this user), CWE-400 / CWE-770 (MaxLogBytes, MaxOps, a bounded wait
// for the lock), CWE-636 (every doubt refuses), NIST AU-10, SI-7, AC-2(3).
//
// Dependencies: Go standard library; golang.org/x/sys (already a dependency of this module) for the file lock.

import (
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

// Fixed words for why an offer (or part of it) was refused. They are the whole vocabulary of Taken.Refused and of
// the audit lines built from it; no input text is ever part of them (CWE-117).
const (
	RefusedForged     = "forged"      // a signature does not verify, or a signed field is outside its allow-list
	RefusedReordered  = "reordered"   // an op's seq is not its parent's seq + 1
	RefusedTruncated  = "truncated"   // an op whose parent is neither in the offer nor here (a hole in the chain)
	RefusedOtherFleet = "other_fleet" // a genesis that is not this file's fleet (or not the pinned fleet)
	RefusedNotPinned  = "not_pinned"  // an empty file, no pin, and no trust on first use
	RefusedRule       = "rule_broken" // signed, but against a membership rule on its own history
	RefusedTime       = "bad_time"    // issued_at before 2024 or more than MaxClockSkew ahead of this clock
	RefusedOversized  = "oversized"   // more bytes or ops than a log may have
	RefusedMalformed  = "malformed"   // not the wire format
)

// lockWait bounds how long Update waits for another writer (CWE-400): a fleet file is small, a writer holds the
// lock for milliseconds.
const lockWait = 20 * time.Second

// refusedWord maps a fleet.go error code to its fixed word.
func refusedWord(err error) string {
	switch ErrCode(err) {
	case "bad_signature", "bad_format", "bad_label", "bad_genesis":
		return RefusedForged
	case "bad_seq":
		return RefusedReordered
	case "unknown_parent":
		return RefusedTruncated
	case "other_fleet":
		return RefusedOtherFleet
	case "bad_time":
		return RefusedTime
	default: // not_member, already_member, removed_device, not_a_member, last_member
		return RefusedRule
	}
}

// overLimit reports whether err is one of the library's bounds (the op may be fine; this log has no room).
func overLimit(err error) bool {
	c := ErrCode(err)
	return c == "full" || c == "too_many_branches"
}

// Keeper is one device's own copy of its fleet log, in the file at its path.
type Keeper struct {
	path string
	pin  string // "" or the fleet id the file must hold
	// FirstUse lets an empty, unpinned file take the first fleet it is offered (trust on first use). Only a caller
	// acting for a person at the keyboard sets it; unattended keepers leave it false (fail closed).
	FirstUse bool

	mu   sync.Mutex
	seen map[string]bool // hashes of the ops that Follow has returned
}

// NewKeeper returns the keeper of the log file at path. pin is "" or the fleet id (64 lowercase hex) the file must
// hold; a file of another fleet is then refused on every load.
func NewKeeper(path, pin string) (*Keeper, error) {
	if path == "" {
		return nil, errors.New("the fleet log file has no name")
	}
	if pin != "" && !isHex(pin, 64) {
		return nil, errors.New("the fleet id must be 64 lowercase hex characters")
	}
	return &Keeper{path: path, pin: pin}, nil
}

// Path is the log file's name.
func (k *Keeper) Path() string { return k.path }

// Pinned reports whether a fleet id was given.
func (k *Keeper) Pinned() bool { return k.pin != "" }

// Load reads and verifies the file. A missing file is an empty log. It takes no lock: the file is only ever replaced
// by rename, so a reader sees one whole version.
//
// Errors: a link, a file that is not regular, not owned by this user or open to group or others (POSIX), too large,
// not a log, any op that does not verify, or another fleet than the pin.
func (k *Keeper) Load(now time.Time) (*Log, error) {
	f, err := openOwnerOnly(k.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxLogBytes+1))
	if err != nil {
		return nil, errors.New("cannot read the fleet log file")
	}
	l, err := Parse(b, now)
	if err != nil {
		return nil, err
	}
	// SECURITY: CWE-345; the pin also guards the file (a swapped file of another fleet is refused).
	if k.pin != "" && l.ID() != "" && l.ID() != k.pin {
		return nil, errors.New("the fleet log file belongs to another fleet than the pinned fleet id")
	}
	return l, nil
}

// Follow is Load for a program that reads the file again and again and decides by it who may do something: it refuses a
// file that lacks an op an earlier Follow of this Keeper returned. A log only ever gains ops, so such a file is an older
// copy that somebody put back, or it was deleted. Safe for several goroutines.
//
// SECURITY: every op of an older copy verifies, so Load alone would accept it, and a removed device would be a member
// again (CWE-294, CWE-613). The memory ends with the program; between runs the owner and the rights of the file count.
func (k *Keeper) Follow(now time.Time) (*Log, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, err := k.Load(now)
	if err != nil {
		return nil, err
	}
	for h := range k.seen {
		if !l.Has(h) {
			return nil, errors.New("the fleet log file lost entries that it had before (an older copy, or deleted): sync it again")
		}
	}
	if k.seen == nil {
		k.seen = map[string]bool{}
	}
	for h := range l.ops {
		k.seen[h] = true
	}
	return l, nil
}

// Update runs change on the log under the file lock and saves the result when it gained ops. It returns the log as
// it now is on disk.
//
// Security: load-change-save is one critical section across processes (CWE-362), so two writers never lose each
// other's ops; a change that lost any op it was given is refused and nothing is written (rollback, CWE-294).
func (k *Keeper) Update(now time.Time, change func(l *Log) error) (*Log, error) {
	unlock, err := lockFile(k.path+".lock", lockWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	l, err := k.Load(now)
	if err != nil {
		return nil, err
	}
	before := l.Ops()
	if err := change(l); err != nil {
		return nil, err
	}
	for _, o := range before {
		if !l.Has(o.Hash()) {
			return nil, errors.New("refused to save a fleet log that lost an op") // SECURITY: never rolled back
		}
	}
	if k.pin != "" && l.ID() != "" && l.ID() != k.pin {
		return nil, errors.New("refused to save a fleet log of another fleet than the pinned fleet id")
	}
	if l.Len() > len(before) {
		if err := l.SaveFile(k.path); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Taken says what Take did with one offer.
type Taken struct {
	Added   int      // ops stored now
	Removed []string // device ids (DeviceID) of devices this offer removed, sorted
	Skipped int      // verified-or-not ops left out because this log is at one of its bounds
	Refused string   // "" or one Refused* word: no op of the offer but removals (and the ops they stand on) was stored
}

// clone copies the log without verifying again (same package: the ops in it were verified when they were added).
func (l *Log) clone() *Log {
	c := &Log{ops: make(map[string]Op, len(l.ops)), children: make(map[string]int, len(l.children)), genesis: l.genesis, removes: l.removes}
	for h, o := range l.ops {
		c.ops[h] = o
	}
	for h, n := range l.children {
		c.children[h] = n
	}
	return c
}

// take is Take on a loaded log (no file); see Take.
func (k *Keeper) take(l *Log, ops []Op, now time.Time) Taken {
	var t Taken
	if len(ops) > MaxOps {
		t.Refused = RefusedOversized // SECURITY: CWE-770; bounded work, nothing of an oversized offer is read
		return t
	}
	// One fleet per file: decide which genesis may be stored before anything is.
	want := l.ID()
	if want == "" {
		want = k.pin
	}
	offer := make(map[string]Op, len(ops))
	for _, o := range ops {
		h := o.Hash()
		offer[h] = o
		if o.Seq == 0 && want != "" && h != want {
			t.Refused = RefusedOtherFleet // SECURITY: CWE-345; two fleets never mix, not even their removals
			return t
		}
	}
	if want == "" && !k.FirstUse && len(ops) > 0 {
		t.Refused = RefusedNotPinned // SECURITY: no trust on first use unless a person asked for it (CWE-636)
		return t
	}
	sorted := append([]Op(nil), ops...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq }) // parents first
	start := l.Len()
	wasRemoved := map[string]bool{}
	for _, o := range l.ops {
		if o.Kind == KindRemove {
			wasRemoved[o.Device] = true
		}
	}

	// 1. Removals first (rule 4): each remove with the ops it stands on, oldest first. Every op is verified by add;
	// a chain that does not verify, or has a hole, is left for step 2, which names the refusal.
	for _, o := range sorted {
		if o.Kind != KindRemove || l.Has(o.Hash()) {
			continue
		}
		var chain []Op
		whole := true
		for h, hops := o.Hash(), 0; h != zeroHash && !l.Has(h); hops++ {
			p, in := offer[h]
			if !in || hops > MaxOps {
				whole = false
				break
			}
			chain = append(chain, p)
			h = p.Prev
		}
		if !whole {
			continue
		}
		for i := len(chain) - 1; i >= 0; i-- {
			if _, err := l.add(chain[i], now, 0); err != nil {
				break
			}
		}
	}

	// 2. The rest, all or nothing, on a copy.
	c := l.clone()
	skipped := map[string]bool{}
	for _, o := range sorted {
		h := o.Hash()
		if c.Has(h) {
			continue
		}
		if skipped[o.Prev] {
			skipped[h] = true // its parent had no room, so it cannot be judged: not a hole in the offer
			continue
		}
		if _, err := c.add(o, now, 0); err != nil {
			if overLimit(err) {
				skipped[h] = true
				continue
			}
			t.Refused = refusedWord(err)
			break
		}
	}
	if t.Refused == "" {
		*l = *c
		t.Skipped = len(skipped)
	}
	t.Added = l.Len() - start
	for _, o := range l.ops {
		if o.Kind == KindRemove && !wasRemoved[o.Device] {
			wasRemoved[o.Device] = true
			t.Removed = append(t.Removed, DeviceID(o.Device))
		}
	}
	sort.Strings(t.Removed)
	return t
}

// Take offers ops from any source, in any order, to the file: removals first, then the rest all or nothing (see the
// file header). It returns what was done and the log as it now is on disk.
//
// Errors are about the file or its lock only; a refused offer is Taken.Refused, not an error.
// Security: nothing is trusted because of where it came from; every op is verified by fleet.go (CWE-347, CWE-345).
func (k *Keeper) Take(ops []Op, now time.Time) (Taken, *Log, error) {
	var t Taken
	l, err := k.Update(now, func(l *Log) error {
		t = k.take(l, ops, now)
		return nil
	})
	if err != nil {
		return Taken{}, nil, err
	}
	return t, l, nil
}
