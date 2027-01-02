package syncfabric

import (
	"fmt"
	"reflect"
	"testing"
)

// TestORSetMergeConvergesAtTagCap verifies that ORSet.Merge remains commutative,
// associative, and idempotent even when concurrent replicas exceed MaxTagsPerElem
// (regression guard for FuzzBoardCRDTConvergence).
func TestORSetMergeConvergesAtTagCap(t *testing.T) {
	a := NewORSet()
	b := NewORSet()
	c := NewORSet()

	for i := 0; i < MaxTagsPerElem; i++ {
		if !a.Add("task-1", fmt.Sprintf("fa@%04d", i)) {
			t.Fatalf("replica a add %d rejected below cap", i)
		}
		if !b.Add("task-1", fmt.Sprintf("fb@%04d", i)) {
			t.Fatalf("replica b add %d rejected below cap", i)
		}
	}
	for i := 0; i < MaxTagsPerElem/2; i++ {
		if !c.Add("task-1", fmt.Sprintf("fc@%04d", i)) {
			t.Fatalf("replica c add %d rejected below cap", i)
		}
	}

	clone := func(src *ORSet) *ORSet {
		dst := NewORSet()
		for k := range src.Tombstones {
			dst.Tombstones[k] = true
		}
		for elem, tags := range src.Adds {
			m := make(map[string]bool, len(tags))
			for tag := range tags {
				m[tag] = true
			}
			dst.Adds[elem] = m
		}
		return dst
	}

	// Repeat across multiple runs to catch Go map iteration randomization.
	for round := 0; round < 20; round++ {
		left := clone(a)
		left.Merge(clone(b))
		left.Merge(clone(c))

		right := clone(c)
		right.Merge(clone(a))
		right.Merge(clone(b))
		right.Merge(clone(a))

		if !reflect.DeepEqual(left.Adds, right.Adds) || !reflect.DeepEqual(left.Tombstones, right.Tombstones) {
			t.Fatalf("round %d: ORSet divergence above MaxTagsPerElem: left=%d right=%d",
				round, len(left.Adds["task-1"]), len(right.Adds["task-1"]))
		}
		if len(left.Adds["task-1"]) != MaxTagsPerElem {
			t.Fatalf("round %d: expected capped len %d, got %d", round, MaxTagsPerElem, len(left.Adds["task-1"]))
		}
	}
}
