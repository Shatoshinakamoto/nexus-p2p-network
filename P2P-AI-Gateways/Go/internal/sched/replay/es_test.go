package replay

import (
	"reflect"
	"testing"
)

// skew is a trace where hand-set weights are poor: model-heavy, bursty.
func skew(n int) []Request {
	out := make([]Request, n)
	for i := range out {
		out[i] = Request{AtMs: int64(i * 40), PromptTokens: 300 + (i%9)*500, OutTokens: 60 + (i%4)*50,
			Tenant: "t", Model: []string{"a", "b", "c"}[(i/3)%3]}
	}
	return out
}

func TestSearchDeterministicAndHeldOut(t *testing.T) {
	cfg := ESConfig{Seed: 7, Lambda: 6, Generations: 8}
	a, err := Search(skew(300), DefaultFleet(), DefaultWeights(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Search(skew(300), DefaultFleet(), DefaultWeights(), cfg)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed gave different results")
	}
	if a.Evaluations != 1+6*8 || a.TrainRecords+a.HeldRecords != 300 {
		t.Fatalf("bookkeeping %+v", a)
	}
	if a.Accepted && !(a.HeldBest.LatencyP95Ms < a.HeldBase.LatencyP95Ms) {
		t.Fatal("accepted without a held-out win")
	}
	if !a.Accepted && a.Proposed != DefaultWeights() {
		t.Fatal("rejected search must return the baseline")
	}
	if err := a.Proposed.Validate(); err != nil {
		t.Fatal(err)
	}
	c, _ := Search(skew(300), DefaultFleet(), DefaultWeights(), ESConfig{Seed: 8, Lambda: 6, Generations: 8})
	if reflect.DeepEqual(a.TrainBest.Weights, c.TrainBest.Weights) && a.Evaluations > 0 && a.TrainBest.Weights != DefaultWeights() {
		t.Fatal("different seeds should explore differently")
	}
}

func TestSearchHostile(t *testing.T) {
	for _, c := range []ESConfig{{Lambda: 65}, {Generations: 201}, {Sigma: -1}, {Sigma: 1e9}, {HeldFrac: 1}, {MinGain: 2}} {
		if _, err := Search(skew(50), DefaultFleet(), DefaultWeights(), c); err == nil {
			t.Fatalf("accepted bad config %+v", c)
		}
	}
	if _, err := Search(skew(1), DefaultFleet(), DefaultWeights(), ESConfig{}); err == nil {
		t.Fatal("1-request trace has no held-out tail")
	}
	bad := DefaultWeights()
	bad.Queue = -1
	if _, err := Search(skew(50), DefaultFleet(), bad, ESConfig{}); err == nil {
		t.Fatal("bad base weights accepted")
	}
	if _, err := (ESSearcher{Lambda: 0}).Propose(DefaultWeights(), nil); err == nil {
		t.Fatal("lambda 0 accepted")
	}
	ws, err := (ESSearcher{Seed: 1, Lambda: 64, Sigma: 100}).Propose(DefaultWeights(), nil)
	if err != nil || len(ws) != 64 {
		t.Fatal(err)
	}
	for _, w := range ws {
		if w.Validate() != nil {
			t.Fatalf("invalid proposal %+v", w)
		}
	}
}

func TestReloadsMetric(t *testing.T) {
	one := Fleet{Nodes: []Node{{Slots: 1, PrefillTPS: 1000, DecodeTPS: 100, LoadMs: 10}}}
	tr := []Request{{AtMs: 0, Model: "a"}, {AtMs: 1, Model: "b"}, {AtMs: 2, Model: "b"}, {AtMs: 3, Model: "a"}}
	m, err := Simulate(tr, one, DefaultWeights())
	if err != nil || m.Reloads != 2 {
		t.Fatalf("reloads=%d err=%v", m.Reloads, err)
	}
}
