package syncfabric

// board_fuzz_test.go -- D19 / ADR-044: property-based tests and fuzzing for the CRDT task board.
// Verifies semilattice join laws (commutativity, associativity, idempotence), multi-replica
// convergence under arbitrary reordering/duplication/partial gossip, bounded field caps, and
// safe rejection of hostile identifiers.

import (
	"fmt"
	mrand "math/rand"
	"reflect"
	"testing"
)

func cloneBoardWire(t testing.TB, b *Board) *Board {
	t.Helper()
	raw, err := b.Encode()
	if err != nil {
		t.Fatalf("encode board: %v", err)
	}
	c, err := DecodeBoard(raw)
	if err != nil {
		t.Fatalf("decode board: %v", err)
	}
	return c
}

func applyBoardOp(b *Board, c *Clock, opByte, taskByte, fieldByte, valByte byte) {
	id := fmt.Sprintf("t%d", taskByte%12)
	fields := []string{"title", "status", "note", "assignee", "priority"}
	field := fields[int(fieldByte)%len(fields)]
	switch opByte % 4 {
	case 0:
		ts := c.Now()
		b.AddTask(id, fmt.Sprintf("%s@%d.%d", ts.Node, ts.Wall, ts.Logical))
	case 1:
		b.RemoveTask(id)
	case 2:
		b.Set(id, field, fmt.Sprintf("v%d", valByte%8), c.Now())
	case 3:
		b.Claim(id, fmt.Sprintf("w%d", valByte%4), c.Now())
	}
}

func TestBoardCRDTAlgebraicProperties(t *testing.T) {
	const baseWall = int64(1_800_000_000_000)
	for seed := int64(1); seed <= 60; seed++ {
		r := mrand.New(mrand.NewSource(seed))
		wall := baseWall
		names := []string{"rep-a", "rep-b", "rep-c"}
		clocks := make([]*Clock, 3)
		reps := make([]*Board, 3)
		for i, n := range names {
			c, err := NewClock(n, func() int64 { wall += int64(r.Intn(4)); return wall }, 60_000)
			if err != nil {
				t.Fatal(err)
			}
			clocks[i] = c
			reps[i] = NewBoard()
		}
		for step := 0; step < 120; step++ {
			i := r.Intn(3)
			applyBoardOp(reps[i], clocks[i], byte(r.Intn(4)), byte(r.Intn(12)), byte(r.Intn(5)), byte(r.Intn(8)))
			if r.Intn(12) == 0 {
				src := r.Intn(3)
				dst := r.Intn(3)
				reps[dst].Merge(cloneBoardWire(t, reps[src]))
			}
		}

		// Idempotence: M(A, A) == A.
		aBefore := reps[0].Digest()
		aDup := cloneBoardWire(t, reps[0])
		aDup.Merge(cloneBoardWire(t, reps[0]))
		if aDup.Digest() != aBefore {
			t.Fatalf("seed %d: idempotence violated", seed)
		}

		// Commutativity: M(A, B) == M(B, A).
		ab := cloneBoardWire(t, reps[0])
		ab.Merge(cloneBoardWire(t, reps[1]))
		ba := cloneBoardWire(t, reps[1])
		ba.Merge(cloneBoardWire(t, reps[0]))
		if ab.Digest() != ba.Digest() || !reflect.DeepEqual(ab.Snapshot(), ba.Snapshot()) {
			t.Fatalf("seed %d: commutativity violated", seed)
		}

		// Associativity: M(M(A, B), C) == M(A, M(B, C)).
		abC := cloneBoardWire(t, ab)
		abC.Merge(cloneBoardWire(t, reps[2]))
		bc := cloneBoardWire(t, reps[1])
		bc.Merge(cloneBoardWire(t, reps[2]))
		aBC := cloneBoardWire(t, reps[0])
		aBC.Merge(bc)
		if abC.Digest() != aBC.Digest() || !reflect.DeepEqual(abC.Snapshot(), aBC.Snapshot()) {
			t.Fatalf("seed %d: associativity violated", seed)
		}

		// Reverse merge order converges to the same digest and snapshot.
		cba := cloneBoardWire(t, reps[2])
		cba.Merge(cloneBoardWire(t, reps[1]))
		cba.Merge(cloneBoardWire(t, reps[0]))
		if cba.Digest() != abC.Digest() {
			t.Fatalf("seed %d: 3-replica order convergence violated", seed)
		}
	}

	// Hostile names and MaxFieldsPerTask cap.
	b := NewBoard()
	if b.AddTask("../bad", "a@1") || b.Set("../bad", "f", "v", Timestamp{Wall: 1, Node: "a"}) {
		t.Fatal("hostile task id accepted")
	}
	if b.Set("ok", "bad field", "v", Timestamp{Wall: 1, Node: "a"}) {
		t.Fatal("hostile field name accepted")
	}
	for i := 0; i < MaxFieldsPerTask; i++ {
		if !b.Set("ok", fmt.Sprintf("f%d", i), "v", Timestamp{Wall: int64(i + 1), Node: "a"}) {
			t.Fatalf("field %d rejected below cap", i)
		}
	}
	if b.Set("ok", "overflow", "v", Timestamp{Wall: 999, Node: "a"}) {
		t.Fatal("MaxFieldsPerTask exceeded")
	}
}

func FuzzBoardCRDTConvergence(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add([]byte{0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, 5, 3, 0, 3, 2})
	f.Add([]byte{255, 13, 99, 7, 1, 13, 2, 4, 0, 13, 5, 8})
	f.Fuzz(func(t *testing.T, data []byte) {
		wall := int64(1_800_000_000_000)
		clocks := make([]*Clock, 3)
		reps := make([]*Board, 3)
		for i, n := range []string{"fa", "fb", "fc"} {
			c, err := NewClock(n, func() int64 { wall++; return wall }, 60_000)
			if err != nil {
				t.Fatal(err)
			}
			clocks[i] = c
			reps[i] = NewBoard()
		}
		for i := 0; i+4 < len(data) && i < 2000; i += 5 {
			idx := int(data[i]) % 3
			applyBoardOp(reps[idx], clocks[idx], data[i+1], data[i+2], data[i+3], data[i+4])
		}
		// Merge in two different permutations; final snapshots and digests must match.
		left := cloneBoardWire(t, reps[0])
		left.Merge(cloneBoardWire(t, reps[1]))
		left.Merge(cloneBoardWire(t, reps[2]))
		right := cloneBoardWire(t, reps[2])
		right.Merge(cloneBoardWire(t, reps[0]))
		right.Merge(cloneBoardWire(t, reps[1]))
		right.Merge(cloneBoardWire(t, reps[0])) // duplicate merge checks idempotence
		if left.Digest() != right.Digest() || !reflect.DeepEqual(left.Snapshot(), right.Snapshot()) {
			t.Fatalf("CRDT divergence: left=%v right=%v", left.Snapshot(), right.Snapshot())
		}
	})
}
