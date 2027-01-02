package quorumsync

import (
	"errors"
	"math"
	"testing"
)

func TestHLCOrderingAdvanceAndObserve(t *testing.T) {
	a := Timestamp{WallMS: 1000, Counter: 1, NodeID: "node-a"}
	b := Timestamp{WallMS: 1000, Counter: 1, NodeID: "node-b"}
	if CompareHLC(a, b) >= 0 || CompareHLC(b, a) <= 0 || CompareHLC(a, a) != 0 {
		t.Fatalf("unexpected HLC total ordering")
	}

	adv, err := AdvanceHLC(a, 900, "node-a")
	if err != nil {
		t.Fatalf("AdvanceHLC: %v", err)
	}
	if CompareHLC(adv, a) <= 0 || adv.WallMS != 1000 || adv.Counter != 2 {
		t.Fatalf("unexpected advanced HLC: %+v", adv)
	}

	// Counter overflow refused.
	if _, err := AdvanceHLC(Timestamp{WallMS: 1000, Counter: math.MaxUint32, NodeID: "node-a"}, 1000, "node-a"); !errors.Is(err, ErrCounterOverflow) {
		t.Fatalf("expected ErrCounterOverflow, got %v", err)
	}

	// Remote clock drift beyond bound refused.
	far := Timestamp{WallMS: 1000 + DefaultMaxDriftMS + 1, Counter: 0, NodeID: "node-b"}
	if _, err := ObserveHLC(a, far, 1000, DefaultMaxDriftMS, "node-a"); !errors.Is(err, ErrClockDrift) {
		t.Fatalf("expected ErrClockDrift, got %v", err)
	}

	// Observe within drift bound advances above both local and remote.
	near := Timestamp{WallMS: 1050, Counter: 4, NodeID: "node-b"}
	obs, err := ObserveHLC(a, near, 1000, DefaultMaxDriftMS, "node-a")
	if err != nil {
		t.Fatalf("ObserveHLC: %v", err)
	}
	if CompareHLC(obs, a) <= 0 || CompareHLC(obs, near) <= 0 {
		t.Fatalf("observed HLC not strictly above inputs: %+v", obs)
	}

	if _, err := ObserveHLC(a, near, 1000, MaxAllowedDriftMS+1, "node-a"); !errors.Is(err, ErrInvalidDriftBound) {
		t.Fatalf("expected ErrInvalidDriftBound, got %v", err)
	}
}

func TestLWWRegisterTieBreakDeterminism(t *testing.T) {
	ts := Timestamp{WallMS: 2000, Counter: 3, NodeID: "node-a"}
	r1 := LWWRegister{Key: "task-1", Value: "alpha", TS: ts, Deleted: false}
	r2 := LWWRegister{Key: "task-1", Value: "zeta", TS: ts, Deleted: false}
	r3 := LWWRegister{Key: "task-1", Value: "alpha", TS: ts, Deleted: true}

	winner, det, err := VerifyLWWDeterminism([]LWWRegister{r1, r2, r3})
	if err != nil {
		t.Fatalf("VerifyLWWDeterminism: %v", err)
	}
	if !det || winner != r3 {
		t.Fatalf("expected deterministic Deleted=true tie-break winner %+v, got det=%v winner=%+v", r3, det, winner)
	}

	// Key mismatch refused.
	other := LWWRegister{Key: "task-2", Value: "x", TS: ts}
	if _, err := MergeLWW(r1, other); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
}

func TestORSetAddWinsAndCommutativity(t *testing.T) {
	// Replica A saw tag-1 removed, Replica B concurrently added tag-2 to same item.
	a := ORSet{
		Elements:   map[string][]string{"item-1": {"tag-1"}, "item-dead": {"tag-dead"}},
		Tombstones: map[string]struct{}{"tag-1": {}, "tag-dead": {}},
	}
	b := ORSet{
		Elements:   map[string][]string{"item-1": {"tag-2"}},
		Tombstones: map[string]struct{}{},
	}

	rep, err := VerifyORSetAddWins(a, b)
	if err != nil {
		t.Fatalf("VerifyORSetAddWins: %v", err)
	}
	if !rep.Commutative || !rep.Idempotent {
		t.Fatalf("expected commutative and idempotent merge: %+v", rep)
	}
	if len(rep.ActiveElements) != 1 || rep.ActiveElements[0] != "item-1" {
		t.Fatalf("expected only item-1 active (add wins), got %v", rep.ActiveElements)
	}
	if len(rep.AddWinsElements) != 1 || rep.AddWinsElements[0] != "item-1" {
		t.Fatalf("expected item-1 in AddWinsElements, got %v", rep.AddWinsElements)
	}

	// Inputs must not have been mutated by merge.
	if len(a.Elements["item-1"]) != 1 || len(b.Tombstones) != 0 {
		t.Fatalf("merge mutated input OR-Sets")
	}

	// Invalid tag rejected.
	bad := ORSet{Elements: map[string][]string{"k": {"bad tag!"}}}
	if _, err := MergeORSet(a, bad); !errors.Is(err, ErrInvalidORSet) {
		t.Fatalf("expected ErrInvalidORSet, got %v", err)
	}
}

func TestMerkleDigestBuildVerifyAndDiff(t *testing.T) {
	d1, err := BuildMerkleDigest(map[string]string{
		"model_a": "sha-1",
		"model_b": "sha-2",
	})
	if err != nil {
		t.Fatalf("BuildMerkleDigest d1: %v", err)
	}
	d2, err := BuildMerkleDigest(map[string]string{
		"model_b": "sha-2",
		"model_a": "sha-1",
	})
	if err != nil {
		t.Fatalf("BuildMerkleDigest d2: %v", err)
	}
	same, err := DiffMerkleDigests(d1, d2)
	if err != nil || !same.Match || len(same.ChangedBuckets) != 0 {
		t.Fatalf("expected identical digests, got %+v err=%v", same, err)
	}

	// Modify one entry; expect exact single changed bucket.
	d3, err := BuildMerkleDigest(map[string]string{
		"model_a": "sha-1-updated",
		"model_b": "sha-2",
	})
	if err != nil {
		t.Fatalf("BuildMerkleDigest d3: %v", err)
	}
	diff, err := DiffMerkleDigests(d1, d3)
	if err != nil || diff.Match || len(diff.ChangedBuckets) != 1 {
		t.Fatalf("expected 1 changed bucket, got %+v err=%v", diff, err)
	}

	// Tampered root must fail VerifyMerkleRoot and DiffMerkleDigests.
	tampered := d1
	tampered.Root = "0" + tampered.Root[1:]
	if tampered.Root == d1.Root {
		tampered.Root = "1" + tampered.Root[1:]
	}
	if err := VerifyMerkleRoot(tampered); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
	if _, err := DiffMerkleDigests(tampered, d2); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on diff, got %v", err)
	}
}
