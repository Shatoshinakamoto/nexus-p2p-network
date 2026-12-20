package gateway

// File: internal/gateway/split_brain_reconcile_test.go
//
// Behavioural tests for split-brain reconcile (roadmap P06/E12). They prove the properties a healed
// partition needs: disjoint ids are unioned, both-sides records heal to the higher sequence, an agreed
// version is kept once, a same-version content divergence and a cross-side public-key change are
// reported as conflicts and kept OUT of the merged view (fail-closed), malformed records are dropped,
// the result is deterministic, and an oversized view is refused.

import (
	"reflect"
	"testing"
)

func rec(id, key string, seq int64, hash string) ReconcileRecord {
	return ReconcileRecord{ID: id, PubkeyHex: key, Seq: seq, UpdatedAtUnix: 1_000_000, ContentHashHex: hash}
}

// a 64-char lowercase-hex content hash from a single nibble, for readable fixtures.
func h(nibble byte) string {
	out := make([]byte, 64)
	for i := range out {
		out[i] = nibble
	}
	return string(out)
}

const keyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const keyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestReconcileUnionsDisjoint(t *testing.T) {
	mesh := []ReconcileRecord{rec("g1", keyA, 1, h('1'))}
	central := []ReconcileRecord{rec("g2", keyB, 1, h('2'))}
	res := Reconcile(mesh, central)
	if len(res.Merged) != 2 {
		t.Fatalf("expected both disjoint records merged, got %d", len(res.Merged))
	}
	if res.Stats.MeshOnly != 1 || res.Stats.CentralOnly != 1 {
		t.Fatalf("stats wrong: %+v", res.Stats)
	}
	if len(res.Conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %+v", res.Conflicts)
	}
}

func TestReconcileHealsByNewerSeq(t *testing.T) {
	// Same id and key, central has the newer advertisement (seq 5 > 3): the newer one wins.
	mesh := []ReconcileRecord{rec("g1", keyA, 3, h('3'))}
	central := []ReconcileRecord{rec("g1", keyA, 5, h('5'))}
	res := Reconcile(mesh, central)
	if len(res.Merged) != 1 || res.Merged[0].Seq != 5 {
		t.Fatalf("expected the seq-5 record to win, got %+v", res.Merged)
	}
	if res.Stats.HealedByNewerSeq != 1 {
		t.Fatalf("stats wrong: %+v", res.Stats)
	}
}

func TestReconcileAgreedSameVersionKeptOnce(t *testing.T) {
	r := rec("g1", keyA, 7, h('7'))
	res := Reconcile([]ReconcileRecord{r}, []ReconcileRecord{r})
	if len(res.Merged) != 1 || res.Stats.AgreedSameVersion != 1 {
		t.Fatalf("agreed record should appear once: %+v / %+v", res.Merged, res.Stats)
	}
	if len(res.Conflicts) != 0 {
		t.Fatalf("no conflict expected: %+v", res.Conflicts)
	}
}

func TestReconcileSameSeqDifferentContentIsConflict(t *testing.T) {
	// Same id+key+seq but different content = a true split the data cannot resolve: fail closed.
	mesh := []ReconcileRecord{rec("g1", keyA, 4, h('a'))}
	central := []ReconcileRecord{rec("g1", keyA, 4, h('c'))}
	res := Reconcile(mesh, central)
	if len(res.Merged) != 0 {
		t.Fatalf("divergent same-version record must NOT be merged: %+v", res.Merged)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Reason != ReasonSameSeqDifferentContent {
		t.Fatalf("expected one same-seq-different-content conflict: %+v", res.Conflicts)
	}
}

func TestReconcileKeyMismatchIsConflict(t *testing.T) {
	// Same id advertises a DIFFERENT key on each side: identity conflict, never merged (CWE-345).
	mesh := []ReconcileRecord{rec("g1", keyA, 9, h('9'))}
	central := []ReconcileRecord{rec("g1", keyB, 2, h('2'))}
	res := Reconcile(mesh, central)
	if len(res.Merged) != 0 {
		t.Fatalf("key-mismatch id must NOT be merged even with a higher seq: %+v", res.Merged)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Reason != ReasonKeyMismatch {
		t.Fatalf("expected one public_key_mismatch conflict: %+v", res.Conflicts)
	}
}

func TestReconcileDropsMalformed(t *testing.T) {
	mesh := []ReconcileRecord{
		rec("g1", keyA, 1, h('1')),
		rec("", keyA, 1, h('1')),       // empty id
		rec("g2", keyA, -1, h('1')),    // negative seq
		rec("g3", "nothex", 1, h('1')), // bad key
		rec("g4", keyA, 1, "ZZZ"),      // bad content hash
		rec("g5\x01", keyA, 1, h('1')), // control char in id
	}
	res := Reconcile(mesh, nil)
	if res.Stats.Dropped != 5 {
		t.Fatalf("expected 5 dropped malformed records, got %d (%+v)", res.Stats.Dropped, res.Stats)
	}
	if len(res.Merged) != 1 || res.Merged[0].ID != "g1" {
		t.Fatalf("only the valid record should merge: %+v", res.Merged)
	}
}

func TestReconcileDedupesWithinView(t *testing.T) {
	// One view lists the same id twice; the highest seq is kept before the cross-view merge.
	mesh := []ReconcileRecord{
		rec("g1", keyA, 2, h('2')),
		rec("g1", keyA, 8, h('8')),
	}
	res := Reconcile(mesh, nil)
	if len(res.Merged) != 1 || res.Merged[0].Seq != 8 {
		t.Fatalf("within-view dedupe should keep seq 8: %+v", res.Merged)
	}
}

func TestReconcileDeterministicOrder(t *testing.T) {
	mesh := []ReconcileRecord{rec("g3", keyA, 1, h('3')), rec("g1", keyA, 1, h('1'))}
	central := []ReconcileRecord{rec("g2", keyA, 1, h('2'))}
	a := Reconcile(mesh, central)
	b := Reconcile(mesh, central)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("reconcile is not deterministic")
	}
	ids := []string{a.Merged[0].ID, a.Merged[1].ID, a.Merged[2].ID}
	if !reflect.DeepEqual(ids, []string{"g1", "g2", "g3"}) {
		t.Fatalf("merged view not sorted by id: %v", ids)
	}
}

func TestReconcileRefusesOversizedView(t *testing.T) {
	big := make([]ReconcileRecord, reconcileMaxView+1)
	for i := range big {
		big[i] = rec("g", keyA, 1, h('1'))
	}
	res := Reconcile(big, nil)
	if len(res.Merged) != 0 || len(res.Conflicts) != 0 || res.Stats.Dropped != 0 {
		t.Fatalf("oversized view must fail closed to an empty result: %+v", res)
	}
}

func TestSideOf(t *testing.T) {
	mesh := []ReconcileRecord{rec("g1", keyA, 1, h('1')), rec("g3", keyA, 1, h('3'))}
	central := []ReconcileRecord{rec("g2", keyA, 1, h('2')), rec("g3", keyA, 1, h('3'))}
	if SideOf("g1", mesh, central) != SideMesh {
		t.Fatalf("g1 should be mesh-only")
	}
	if SideOf("g2", mesh, central) != SideCentral {
		t.Fatalf("g2 should be central-only")
	}
	if SideOf("g3", mesh, central) != SideBoth {
		t.Fatalf("g3 should be both")
	}
}

func TestReconcileKeylessViewsMergeOnContent(t *testing.T) {
	// Views that carry no keys (PubkeyHex empty on both) still reconcile by seq/content; equal empty
	// keys are "equal", so this is a content comparison, not a key mismatch.
	mesh := []ReconcileRecord{rec("g1", "", 1, h('1'))}
	central := []ReconcileRecord{rec("g1", "", 2, h('2'))}
	res := Reconcile(mesh, central)
	if len(res.Merged) != 1 || res.Merged[0].Seq != 2 || len(res.Conflicts) != 0 {
		t.Fatalf("keyless views should heal by seq, no conflict: %+v / %+v", res.Merged, res.Conflicts)
	}
}
