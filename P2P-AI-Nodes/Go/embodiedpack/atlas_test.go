package embodiedpack

// atlas_test.go -- the check of a pack's screen map (atlas.go, ENW-12): the 61 shared targets of nexus-database give the same
// answer in a map as in a skill, the maps that nexus-database wrote pass, and what cannot be read is refused.
// Fixtures only: no secrets, no network.

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// mapOf is an atlas segment with one harmless step and one with the given action (JSON text of its value).
func mapOf(action string) string {
	return `{"states":[],"edges":[{"from":"a","action":"click|button:Open","to":"b","ok":1,"fail":0},{"from":"b","action":` + action + `,"to":"a","ok":1,"fail":0}]}`
}

func TestIrreversibleMapStepsSharedTargets(t *testing.T) {
	raw, err := os.ReadFile("testdata/enw12-irreversible-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Targets []struct {
			Target       string `json:"target"`
			Irreversible bool   `json:"irreversible"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, r := range doc.Targets {
		if _, ok := actionTarget("click|" + r.Target); !ok {
			continue // too long or not a target of a map: refused, see below
		}
		read++
		action, _ := json.Marshal("click|" + r.Target)
		n, err := IrreversibleMapSteps(mapOf(string(action)))
		if err != nil || (n == 1) != r.Irreversible {
			t.Errorf("%q: %d steps, %v; the skill check says %v", r.Target, n, err, r.Irreversible)
		}
	}
	if read < 50 {
		t.Fatalf("only %d of %d targets were read", read, len(doc.Targets))
	}
}

func TestIrreversibleMapStepsRealMaps(t *testing.T) {
	seen := 0
	for _, f := range []string{"pack-vector.json", "embodied-pack-cross-language-vectors.json"} {
		raw, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			Segments map[string]string `json:"segments"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if seg, ok := p.Segments["atlas"]; ok {
			seen++
			if n, err := IrreversibleMapSteps(seg); n != 0 || err != nil {
				t.Errorf("%s: %d steps, %v", f, n, err)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("%d maps read", seen)
	}
}

func TestIrreversibleMapStepsFailsClosed(t *testing.T) {
	for name, seg := range map[string]string{
		"not JSON":            `{"edges":`,
		"edges is a text":     `{"edges":"click|button:Open"}`,
		"edge is a list":      `{"edges":[["a","click|button:Open","b",1,0]]}`,
		"no action":           `{"edges":[{"from":"a","to":"b"}]}`,
		"action is null":      mapOf(`null`),
		"action is an object": mapOf(`{"kind":"click","target":"button:Open"}`),
		"no kind":             mapOf(`"button:Open"`),
		"empty kind":          mapOf(`"|button:Open"`),
		"strange kind":        mapOf(`"Click it|button:Open"`),
		"second bar":          mapOf(`"click|button:Open|button:Close"`),
		"control character":   mapOf(`"click|button:Open\u0007"`),
		"too long":            mapOf(`"click|button:` + strings.Repeat("a", 260) + `"`),
		"repeated key":        `{"edges":[{"action":"click|button:Open","action":"click|button:Close"}]}`,
		"capital letter":      `{"edges":[{"Action":"click|button:Open"}]}`,
		"repeated list":       `{"edges":[],"edges":[]}`,
	} {
		if n, err := IrreversibleMapSteps(seg); !errors.Is(err, ErrAtlas) {
			t.Errorf("%s: %d, %v", name, n, err)
		}
	}
	for _, seg := range []string{`{}`, `{"states":[]}`, `{"states":[],"edges":[]}`, mapOf(`"key|ctrl+s"`), mapOf(`"wait|"`)} {
		if n, err := IrreversibleMapSteps(seg); n != 0 || err != nil {
			t.Errorf("%s: %d, %v", seg, n, err)
		}
	}
}
