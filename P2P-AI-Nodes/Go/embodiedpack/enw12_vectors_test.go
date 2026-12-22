// enw12_vectors_test.go -- NXDB-58.W12 / ENW-12: the irreversible-step check must agree with nexus-database's
// `body_pack::target_irreversible` / `irreversible_skills` on the shared vector written by the Rust side
// (nexus-database crates/nxdb/tests/data/enw12-irreversible-vectors.json, copied to testdata/).
//
// Security: the vector is a test fixture (no secrets); it pins the same deny list in both languages so a pack the
// NXDB server refuses is refused by the gateway and the other way round (OWASP LLM06, CWE-20).
package embodiedpack

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestNXDBIrreversibleVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/enw12-irreversible-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Targets []struct {
			Target       string `json:"target"`
			Irreversible bool   `json:"irreversible"`
		} `json:"targets"`
		Segment             string   `json:"segment"`
		SegmentIrreversible []string `json:"segment_irreversible"`
		BadSegments         []string `json:"bad_segments"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Targets) < 61 { // the list only grows; fewer means an old copy of the file
		t.Fatalf("only %d targets", len(doc.Targets))
	}
	for _, r := range doc.Targets {
		if got := targetIrreversible(r.Target); got != r.Irreversible {
			t.Errorf("%q: Go %v, NXDB %v", r.Target, got, r.Irreversible)
		}
	}
	got, err := IrreversibleSkills(doc.Segment)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, doc.SegmentIrreversible) {
		t.Errorf("segment: Go %v, NXDB %v", got, doc.SegmentIrreversible)
	}
	for _, b := range doc.BadSegments {
		if _, err := IrreversibleSkills(b); err == nil {
			t.Errorf("bad segment %q accepted", b)
		}
	}
}
