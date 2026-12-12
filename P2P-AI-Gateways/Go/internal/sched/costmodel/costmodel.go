// Package costmodel is EV-3: a small OFFLINE least-squares regression that predicts job latency from trace
// features (PRC-G-29b, G-26).
//
// Purpose: gives the Auto route a data-driven cost estimate to compare with the hand-set heuristic, trained from
// recorded jobs. It is saved as JSON together with its evaluation error. NO runtime wiring: the opt-in hook is
// only the Predictor interface below, and nothing in the gateway imports this package (ADR-051 R-3).
// Inputs / trust boundaries: a JSONL sample file and a model JSON file, both untrusted; size-, line- and
// range-checked, unknown fields rejected. Output: JSON model + error report on stdout/file chosen by the caller.
// Security controls: CWE-20, CWE-400 (byte/line/feature caps, fixed 4x4 solve), CWE-190/CWE-369 (finite checks,
// singular-matrix detection), NIST SI-10, SC-5. Deterministic: no randomness, no clock.
// Dependencies: standard library only.
package costmodel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// Caps (CWE-400).
const (
	MaxSamples    = 500_000
	MaxLineBytes  = 1024
	MaxFileBytes  = 64 << 20
	MaxModelBytes = 16 << 10
	MaxTokens     = 4_000_000
	MaxModelB     = 10_000.0 // billions of parameters
	MaxTPS        = 1e7
	MaxLatencyMs  = 3_600_000.0
	NFeatures     = 4
	ModelVersion  = 1
)

// Sample is one observed job: counts only, no prompt text.
type Sample struct {
	PromptTokens int     `json:"prompt_tokens"`
	ModelSizeB   float64 `json:"model_size_b"` // parameters in billions
	NodeTPS      float64 `json:"node_tps"`     // node tokens per second
	LatencyMs    float64 `json:"latency_ms"`
}

// Features returns the regression row [1, prompt_k, size_b, 1000/tps]. The last term is the per-1k-token time.
func Features(promptTokens int, sizeB, tps float64) [NFeatures]float64 {
	return [NFeatures]float64{1, float64(promptTokens) / 1000, sizeB, 1000 / tps}
}

// Eval is the held-out error report.
type Eval struct {
	TrainN  int     `json:"train_n"`
	TestN   int     `json:"test_n"`
	MAEMs   float64 `json:"test_mae_ms"`
	RMSEMs  float64 `json:"test_rmse_ms"`
	MAPE    float64 `json:"test_mape"`                 // mean |err|/actual, 0..inf
	BaseMAE float64 `json:"test_mae_ms_mean_baseline"` // predicting the train mean, for context
}

// Model is the saved artefact.
type Model struct {
	Version int                `json:"version"`
	Names   [NFeatures]string  `json:"features"`
	Coef    [NFeatures]float64 `json:"coef"`
	Eval    Eval               `json:"eval"`
}

// Predictor is the opt-in hook stub (documented in docs/features/sched-replay.md). Default wiring: none. A
// future gateway change may accept one behind a flag and a measured PC trial; this package never self-installs.
type Predictor interface {
	PredictMs(promptTokens int, sizeB, tps float64) (float64, error)
}

var featureNames = [NFeatures]string{"bias", "prompt_k_tokens", "model_size_b", "ms_per_k_tokens_at_node_tps"}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

func (s Sample) valid() bool {
	return s.PromptTokens >= 0 && s.PromptTokens <= MaxTokens && finite(s.ModelSizeB) && s.ModelSizeB >= 0 &&
		s.ModelSizeB <= MaxModelB && finite(s.NodeTPS) && s.NodeTPS > 0 && s.NodeTPS <= MaxTPS &&
		finite(s.LatencyMs) && s.LatencyMs >= 0 && s.LatencyMs <= MaxLatencyMs
}

// ParseSamples reads JSONL samples. Security: capped bytes/lines/count, strict shape, errors cite line numbers only.
func ParseSamples(r io.Reader) ([]Sample, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxFileBytes+1))
	sc.Buffer(make([]byte, 0, 1024), MaxLineBytes+1)
	var out []Sample
	ln, read := 0, 0
	for sc.Scan() {
		ln++
		line := bytes.TrimSpace(sc.Bytes())
		read += len(line) + 1
		if read > MaxFileBytes {
			return nil, errors.New("samples file too large")
		}
		if len(line) == 0 {
			continue
		}
		if len(out) >= MaxSamples {
			return nil, fmt.Errorf("more than %d samples", MaxSamples)
		}
		var s Sample
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil || dec.More() || !s.valid() {
			return nil, fmt.Errorf("line %d: invalid sample", ln)
		}
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("samples: line %d unreadable or too long", ln+1)
	}
	return out, nil
}

// Train fits ridge-regularised least squares on every sample whose index%5 != 0 and evaluates on the rest
// (deterministic 80/20 split, no shuffling). Needs >= 10 samples. Security: fixed 4x4 normal equations solved by
// Gaussian elimination with partial pivoting; a (near-)singular system is an error, never a NaN model (CWE-369).
func Train(samples []Sample) (Model, error) {
	if len(samples) < 10 || len(samples) > MaxSamples {
		return Model{}, fmt.Errorf("need 10..%d samples", MaxSamples)
	}
	var a [NFeatures][NFeatures + 1]float64
	var train, test []Sample
	var sumY float64
	for i, s := range samples {
		if !s.valid() {
			return Model{}, errors.New("invalid sample")
		}
		if i%5 == 0 {
			test = append(test, s)
			continue
		}
		train = append(train, s)
		sumY += s.LatencyMs
		x := Features(s.PromptTokens, s.ModelSizeB, s.NodeTPS)
		for r := 0; r < NFeatures; r++ {
			for c := 0; c < NFeatures; c++ {
				a[r][c] += x[r] * x[c]
			}
			a[r][NFeatures] += x[r] * s.LatencyMs
		}
	}
	const ridge = 1e-6 // tiny, keeps collinear-but-solvable systems stable
	for r := 1; r < NFeatures; r++ {
		a[r][r] += ridge
	}
	coef, err := solve(a)
	if err != nil {
		return Model{}, err
	}
	m := Model{Version: ModelVersion, Names: featureNames, Coef: coef}
	mean := sumY / float64(len(train))
	var ae, se, ape, bae float64
	for _, s := range test {
		p, err := m.PredictMs(s.PromptTokens, s.ModelSizeB, s.NodeTPS)
		if err != nil {
			return Model{}, err
		}
		d := p - s.LatencyMs
		ae += math.Abs(d)
		se += d * d
		ape += math.Abs(d) / math.Max(1, s.LatencyMs)
		bae += math.Abs(mean - s.LatencyMs)
	}
	n := float64(len(test))
	m.Eval = Eval{TrainN: len(train), TestN: len(test), MAEMs: r4(ae / n), RMSEMs: r4(math.Sqrt(se / n)),
		MAPE: r4(ape / n), BaseMAE: r4(bae / n)}
	return m, nil
}

func r4(f float64) float64 { return math.Round(f*1e4) / 1e4 }

func solve(a [NFeatures][NFeatures + 1]float64) ([NFeatures]float64, error) {
	var x [NFeatures]float64
	scale := 0.0
	for i := 0; i < NFeatures; i++ {
		scale = math.Max(scale, math.Abs(a[i][i]))
	}
	for c := 0; c < NFeatures; c++ {
		p := c
		for r := c + 1; r < NFeatures; r++ {
			if math.Abs(a[r][c]) > math.Abs(a[p][c]) {
				p = r
			}
		}
		if math.Abs(a[p][c]) <= 1e-8*scale || !finite(a[p][c]) { // relative test: tolerates unit scale, catches collinearity
			return x, errors.New("samples do not determine the model (singular system); vary prompt size, model size and node speed")
		}
		a[c], a[p] = a[p], a[c]
		for r := c + 1; r < NFeatures; r++ {
			f := a[r][c] / a[c][c]
			for k := c; k <= NFeatures; k++ {
				a[r][k] -= f * a[c][k]
			}
		}
	}
	for r := NFeatures - 1; r >= 0; r-- {
		v := a[r][NFeatures]
		for k := r + 1; k < NFeatures; k++ {
			v -= a[r][k] * x[k]
		}
		x[r] = v / a[r][r]
		if !finite(x[r]) {
			return x, errors.New("non-finite coefficient")
		}
	}
	return x, nil
}

// PredictMs implements Predictor. Output is clamped to >= 0. Security: inputs range-checked (CWE-20).
func (m Model) PredictMs(promptTokens int, sizeB, tps float64) (float64, error) {
	s := Sample{PromptTokens: promptTokens, ModelSizeB: sizeB, NodeTPS: tps}
	if !s.valid() {
		return 0, errors.New("prediction input out of range")
	}
	x := Features(promptTokens, sizeB, tps)
	v := 0.0
	for i := range x {
		v += m.Coef[i] * x[i]
	}
	if !finite(v) {
		return 0, errors.New("non-finite prediction")
	}
	return math.Max(0, v), nil
}

// Save writes the model as indented JSON.
func (m Model) Save(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(m)
}

// Load reads and validates a model file (size cap, strict shape, finite coefficients, version match).
func Load(r io.Reader) (Model, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxModelBytes+1))
	if err != nil || len(b) > MaxModelBytes {
		return Model{}, errors.New("model file unreadable or too large")
	}
	var m Model
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.More() {
		return Model{}, errors.New("model file malformed")
	}
	if m.Version != ModelVersion {
		return Model{}, errors.New("unsupported model version")
	}
	for _, c := range m.Coef {
		if !finite(c) || math.Abs(c) > 1e12 {
			return Model{}, errors.New("model coefficient out of range")
		}
	}
	return m, nil
}
