package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

// synth builds a deterministic synthetic trace (no randomness: arithmetic pattern only).
func synth(n int) []Request {
	out := make([]Request, n)
	for i := range out {
		out[i] = Request{AtMs: int64(i * 150), PromptTokens: 200 + (i%7)*300, OutTokens: 50 + (i%5)*40,
			Tenant: fmt.Sprintf("t%d", i%4), Model: fmt.Sprintf("m%d", i%3)}
	}
	return out
}

func TestDeterministic(t *testing.T) {
	a, err := Simulate(synth(500), DefaultFleet(), DefaultWeights())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Simulate(synth(500), DefaultFleet(), DefaultWeights())
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) || !reflect.DeepEqual(a, b) {
		t.Fatal("non-deterministic output")
	}
	if a.Requests != 500 || a.LatencyP95Ms < a.LatencyP50Ms || a.Utilisation <= 0 || a.Utilisation > 1 ||
		a.Fairness <= 0 || a.Fairness > 1 {
		t.Fatalf("implausible metrics %+v", a)
	}
}

func TestInputOrderIrrelevant(t *testing.T) {
	tr := synth(100)
	rev := make([]Request, len(tr))
	for i := range tr {
		rev[len(tr)-1-i] = tr[i]
	}
	a, _ := Simulate(tr, DefaultFleet(), DefaultWeights())
	b, _ := Simulate(rev, DefaultFleet(), DefaultWeights())
	if a.LatencyP95Ms != b.LatencyP95Ms {
		t.Fatal("order of unique-time requests changed the result")
	}
}

func TestWeightsChangeOutcome(t *testing.T) {
	d, _ := Simulate(synth(400), DefaultFleet(), DefaultWeights())
	only := Weights{Latency: 1000} // pile everything on the lowest-RTT node
	o, _ := Simulate(synth(400), DefaultFleet(), only)
	if d.WaitP95Ms == o.WaitP95Ms && d.LatencyP95Ms == o.LatencyP95Ms {
		t.Fatal("weights had no effect")
	}
}

func TestParseWeightsHostile(t *testing.T) {
	bad := []string{`{"queue":-1}`, `{"queue":1e999}`, `{"queue":"x"}`, `{"bogus":1}`, `{"queue":1} {}`, `{"speed":1001}`, ``, `[1]`}
	for _, s := range bad {
		if _, err := ParseWeights(strings.NewReader(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, err := ParseWeights(strings.NewReader(`{"queue":5}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWeights(strings.NewReader(`{"queue":` + strings.Repeat("1", MaxJSONBytes) + `}`)); err == nil {
		t.Error("oversized weights accepted")
	}
}

func TestParseFleetHostile(t *testing.T) {
	bad := []string{`{"nodes":[]}`, `{"nodes":[{"slots":0,"prefill_tps":1,"decode_tps":1}]}`,
		`{"nodes":[{"slots":1,"prefill_tps":0,"decode_tps":1}]}`, `{"nodes":[{"slots":1,"prefill_tps":1,"decode_tps":1,"fail_rate":2}]}`,
		`{"nodes":[{"slots":999,"prefill_tps":1,"decode_tps":1}]}`, `{"nodes":[{"slots":1,"prefill_tps":1,"decode_tps":1,"x":1}]}`}
	for _, s := range bad {
		if _, err := ParseFleet(strings.NewReader(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	var sb strings.Builder
	sb.WriteString(`{"nodes":[`)
	for i := 0; i <= MaxNodes; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"slots":1,"prefill_tps":1,"decode_tps":1}`)
	}
	sb.WriteString(`]}`)
	if _, err := ParseFleet(strings.NewReader(sb.String())); err == nil {
		t.Error("oversized fleet accepted")
	}
}

func TestParseTraceHostile(t *testing.T) {
	bad := []string{`{"at_ms":-1}`, `{"at_ms":1,"prompt_tokens":-5}`, `{"at_ms":1,"prompt_tokens":99999999}`,
		`{"at_ms":9223372036854775807}`, `{"at_ms":1,"extra":1}`, `not json`, `{"at_ms":1,"tenant":"a\u0000b"}`,
		`{"at_ms":1,"tenant":"` + strings.Repeat("a", 65) + `"}`, `{"at_ms":1}{"at_ms":2}`,
		`{"at_ms":1,"x":"` + strings.Repeat("a", MaxLineBytes) + `"}`, ``, "\n\n"}
	for _, s := range bad {
		if _, err := ParseTrace(strings.NewReader(s)); err == nil {
			t.Errorf("accepted %.40q", s)
		}
	}
	// Error text must not echo hostile content (log injection).
	_, err := ParseTrace(strings.NewReader(`{"at_ms":1,"tenant":"evil\u001b[31m"}`))
	if err == nil || strings.Contains(err.Error(), "evil") {
		t.Errorf("error echoes content: %v", err)
	}
}

func TestParseTraceTooManyTenantsAndLines(t *testing.T) {
	var sb strings.Builder
	for i := 0; i <= MaxTenants; i++ {
		fmt.Fprintf(&sb, "{\"at_ms\":%d,\"tenant\":\"t%d\"}\n", i, i)
	}
	if _, err := ParseTrace(strings.NewReader(sb.String())); err == nil {
		t.Error("too many tenants accepted")
	}
	line := "{\"at_ms\":1}\n"
	if _, err := ParseTrace(strings.NewReader(strings.Repeat(line, MaxTraceLines+1))); err == nil {
		t.Error("too many lines accepted")
	}
}

func TestSimulateGuards(t *testing.T) {
	if _, err := Simulate(nil, DefaultFleet(), DefaultWeights()); err == nil {
		t.Error("empty trace accepted")
	}
	if _, err := Simulate(synth(3), DefaultFleet(), Weights{Queue: math.NaN()}); err == nil {
		t.Error("NaN weight accepted")
	}
	if _, err := Simulate(synth(3), Fleet{}, DefaultWeights()); err == nil {
		t.Error("empty fleet accepted")
	}
	// Extreme but valid values must not panic or overflow.
	big := []Request{{AtMs: MaxAtMs, PromptTokens: MaxTokens, OutTokens: MaxTokens}, {AtMs: 0}}
	if _, err := Simulate(big, DefaultFleet(), DefaultWeights()); err != nil {
		t.Error(err)
	}
}

func TestSearchStubAndSplit(t *testing.T) {
	if _, err := (NoSearch{}).Propose(DefaultWeights(), nil); err != ErrNotImplemented {
		t.Fatal("stub must report not implemented")
	}
	tr, h := SplitHeldOut(synth(10), 0.7)
	if len(tr) != 7 || len(h) != 3 {
		t.Fatalf("split %d/%d", len(tr), len(h))
	}
	var _ Searcher = NoSearch{}
	var _ Objective = P95Objective
}
