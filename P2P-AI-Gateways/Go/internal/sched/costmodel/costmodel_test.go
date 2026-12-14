package costmodel

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

func synth(n int) []Sample {
	out := make([]Sample, n)
	for i := range out {
		p, sz, tps := 100+(i*37)%3000, float64(1+(i*3)%13), float64(20+(i*11)%200)
		out[i] = Sample{PromptTokens: p, ModelSizeB: sz, NodeTPS: tps,
			LatencyMs: 50 + 0.8*float64(p)/1000*1000/10 + 12*sz + 3000/tps*10}
	}
	return out
}

func TestTrainRecoversLinear(t *testing.T) {
	m, err := Train(synth(200))
	if err != nil {
		t.Fatal(err)
	}
	if m.Eval.TestN != 40 || m.Eval.TrainN != 160 || m.Eval.MAEMs > 1 || m.Eval.MAEMs >= m.Eval.BaseMAE {
		t.Fatalf("eval %+v", m.Eval)
	}
	var b bytes.Buffer
	if err := m.Save(&b); err != nil {
		t.Fatal(err)
	}
	l, err := Load(&b)
	if err != nil || l.Coef != m.Coef {
		t.Fatal("round trip", err)
	}
	m2, _ := Train(synth(200))
	if m2.Coef != m.Coef {
		t.Fatal("non-deterministic")
	}
	var _ Predictor = m
}

func TestHostile(t *testing.T) {
	if _, err := Train(synth(5)); err == nil {
		t.Fatal("tiny set accepted")
	}
	same := make([]Sample, 30)
	for i := range same {
		same[i] = Sample{PromptTokens: 10, ModelSizeB: 1, NodeTPS: 10, LatencyMs: 5}
	}
	if _, err := Train(same); err == nil {
		t.Fatal("singular system accepted")
	}
	for _, l := range []string{`{"prompt_tokens":-1,"model_size_b":1,"node_tps":1,"latency_ms":1}`,
		`{"prompt_tokens":1,"model_size_b":1,"node_tps":0,"latency_ms":1}`,
		`{"prompt_tokens":1,"model_size_b":1,"node_tps":1,"latency_ms":1,"x":1}`,
		`{"prompt_tokens":1,"model_size_b":1e999,"node_tps":1,"latency_ms":1}`,
		`not json`, strings.Repeat("a", MaxLineBytes+10)} {
		if _, err := ParseSamples(strings.NewReader(l)); err == nil {
			t.Fatalf("accepted %.30q", l)
		}
	}
	m, _ := Train(synth(50))
	if _, err := m.PredictMs(1, 1, math.NaN()); err == nil {
		t.Fatal("NaN tps accepted")
	}
	if _, err := Load(strings.NewReader(`{"version":1,"coef":[1e300,0,0,0]}`)); err == nil {
		t.Fatal("huge coef accepted")
	}
	if _, err := Load(strings.NewReader(`{"version":2}`)); err == nil {
		t.Fatal("bad version accepted")
	}
	if _, err := Load(strings.NewReader(strings.Repeat(" ", MaxModelBytes+5))); err == nil {
		t.Fatal("oversize model accepted")
	}
	_ = fmt.Sprint()
}
