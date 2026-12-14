// Package replay is the EV-1 offline replay harness: it replays a recorded request trace against a vector of
// scheduler weights and reports latency, queue wait, utilisation and fairness (PRC-G-29, G-26).
//
// Purpose: lets a person (or, later, the EV-2 search) compare hand-set weights with candidate weights on a
// recorded trace WITHOUT touching the live gateway. Output is a proposal input only; nothing here is applied.
// Inputs / trust boundaries: a JSONL trace file, a weights JSON file and an optional fleet JSON file. All three are
// untrusted; every parser is size-bounded, closed-shape (unknown fields rejected) and range-checked.
// Security controls: CWE-20 (strict validation), CWE-400 (caps on bytes, lines, nodes, slots, tenants and total
// work), CWE-190 (int64 time, token caps), CWE-1333 n/a (no regexps), NIST SI-10, SC-5. No network, no writes,
// no goroutines, no clock and no randomness: the same inputs always give byte-identical output (determinism).
// Dependencies: standard library only (leaf package; imports nothing of the gateway, ADR-051 R-3).
package replay

import (
	"bufio"
	"bytes"
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
)

// Hard caps (CWE-400). They are variables-free constants so a hostile file cannot raise them.
const (
	MaxTraceBytes = 128 << 20   // whole trace file
	MaxTraceLines = 1_000_000   // requests
	MaxLineBytes  = 4096        // one JSONL line
	MaxJSONBytes  = 64 << 10    // weights and fleet files
	MaxNodes      = 1024        // fleet size
	MaxSlots      = 256         // concurrent requests per node
	MaxTokens     = 4_000_000   // per prompt / output
	MaxAtMs       = 1 << 41     // about 70 years in ms; keeps int64 sums far from overflow
	MaxTenants    = 10_000      // distinct tenant labels
	MaxLabelBytes = 64          // tenant / model label
	MaxWork       = 200_000_000 // requests x nodes scoring steps
	MaxWeight     = 1000.0
	MaxSpeedTPS   = 1e7
	MaxMs         = 3_600_000.0 // rtt / load time per node
)

// Weights mirrors the gateway scheduler's score terms (scheduler.go: wAffinity, wHeadroom, wQueue, wSpeed,
// wHealth, wLatency). Defaults are today's constants.
type Weights struct {
	Affinity float64 `json:"affinity"`
	Headroom float64 `json:"headroom"`
	Queue    float64 `json:"queue"`
	Speed    float64 `json:"speed"`
	Health   float64 `json:"health"`
	Latency  float64 `json:"latency"`
}

// DefaultWeights returns the hand-set weights the gateway uses today.
func DefaultWeights() Weights {
	return Weights{Affinity: 25, Headroom: 10, Queue: 30, Speed: 25, Health: 10, Latency: 20}
}

// Request is one trace line. Counts and labels only (no prompt text), like the engine shadow trace.
type Request struct {
	AtMs         int64  `json:"at_ms"`
	PromptTokens int    `json:"prompt_tokens"`
	OutTokens    int    `json:"out_tokens"`
	Tenant       string `json:"tenant,omitempty"`
	Model        string `json:"model,omitempty"`
}

// Node describes one simulated node.
type Node struct {
	Slots      int     `json:"slots"`
	PrefillTPS float64 `json:"prefill_tps"`
	DecodeTPS  float64 `json:"decode_tps"`
	RTTMs      float64 `json:"rtt_ms,omitempty"`
	LoadMs     float64 `json:"load_ms,omitempty"`   // cost of switching the resident model
	FailRate   float64 `json:"fail_rate,omitempty"` // 0..1, recent failure share (feeds the health term only)
}

// Fleet is the simulated cluster.
type Fleet struct {
	Nodes []Node `json:"nodes"`
}

// DefaultFleet is a small mixed fleet used when no fleet file is given.
func DefaultFleet() Fleet {
	return Fleet{Nodes: []Node{
		{Slots: 4, PrefillTPS: 2000, DecodeTPS: 80, RTTMs: 5, LoadMs: 4000},
		{Slots: 2, PrefillTPS: 800, DecodeTPS: 40, RTTMs: 20, LoadMs: 6000},
		{Slots: 2, PrefillTPS: 400, DecodeTPS: 20, RTTMs: 60, LoadMs: 8000, FailRate: 0.05},
	}}
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

// Validate range-checks the weights (CWE-20). Security: rejects NaN/Inf, which would poison every score.
func (w Weights) Validate() error {
	for name, v := range map[string]float64{"affinity": w.Affinity, "headroom": w.Headroom, "queue": w.Queue,
		"speed": w.Speed, "health": w.Health, "latency": w.Latency} {
		if !finite(v) || v < 0 || v > MaxWeight {
			return fmt.Errorf("weight %s out of range 0..%v", name, MaxWeight)
		}
	}
	return nil
}

// Validate range-checks the fleet (CWE-20, CWE-400).
func (f Fleet) Validate() error {
	if len(f.Nodes) == 0 || len(f.Nodes) > MaxNodes {
		return fmt.Errorf("fleet needs 1..%d nodes", MaxNodes)
	}
	for i, n := range f.Nodes {
		if n.Slots < 1 || n.Slots > MaxSlots {
			return fmt.Errorf("node %d: slots must be 1..%d", i, MaxSlots)
		}
		if !finite(n.PrefillTPS) || n.PrefillTPS <= 0 || n.PrefillTPS > MaxSpeedTPS ||
			!finite(n.DecodeTPS) || n.DecodeTPS <= 0 || n.DecodeTPS > MaxSpeedTPS {
			return fmt.Errorf("node %d: speeds must be >0 and <=%v", i, MaxSpeedTPS)
		}
		if !finite(n.RTTMs) || n.RTTMs < 0 || n.RTTMs > MaxMs || !finite(n.LoadMs) || n.LoadMs < 0 || n.LoadMs > MaxMs {
			return fmt.Errorf("node %d: rtt_ms/load_ms out of range", i)
		}
		if !finite(n.FailRate) || n.FailRate < 0 || n.FailRate > 1 {
			return fmt.Errorf("node %d: fail_rate must be 0..1", i)
		}
	}
	return nil
}

func decodeStrict(r io.Reader, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, MaxJSONBytes+1))
	if err != nil {
		return err
	}
	if len(b) > MaxJSONBytes {
		return fmt.Errorf("json larger than %d bytes", MaxJSONBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // SECURITY: closed shape (CWE-20)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after json value")
	}
	return nil
}

// ParseWeights reads a weights file. Missing keys are rejected only if unknown keys appear; absent keys keep the
// default so a file may override a subset. Security: size cap, unknown fields rejected, ranges checked.
func ParseWeights(r io.Reader) (Weights, error) {
	w := DefaultWeights()
	if err := decodeStrict(r, &w); err != nil {
		return Weights{}, fmt.Errorf("weights: %w", err)
	}
	return w, w.Validate()
}

// ParseFleet reads a fleet file (same controls as ParseWeights).
func ParseFleet(r io.Reader) (Fleet, error) {
	var f Fleet
	if err := decodeStrict(r, &f); err != nil {
		return Fleet{}, fmt.Errorf("fleet: %w", err)
	}
	return f, f.Validate()
}

func validLabel(s string) bool {
	if len(s) > MaxLabelBytes {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x20 || c == 0x7f { // SECURITY: no control characters (log injection, CWE-117)
			return false
		}
	}
	return true
}

// ParseTrace reads a JSONL trace: one Request per line, blank lines skipped. Security: total bytes, line count
// and line length are capped; unknown fields, negative or oversized numbers, control characters in labels and
// too many tenants are rejected. Errors name the line number only, never echo content.
func ParseTrace(r io.Reader) ([]Request, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxTraceBytes+1))
	sc.Buffer(make([]byte, 0, 4096), MaxLineBytes+1)
	var out []Request
	tenants := map[string]struct{}{}
	read, ln := 0, 0
	for sc.Scan() {
		ln++
		line := bytes.TrimSpace(sc.Bytes())
		read += len(line) + 1
		if read > MaxTraceBytes {
			return nil, fmt.Errorf("trace larger than %d bytes", MaxTraceBytes)
		}
		if len(line) == 0 {
			continue
		}
		if len(line) > MaxLineBytes {
			return nil, fmt.Errorf("line %d: longer than %d bytes", ln, MaxLineBytes)
		}
		if len(out) >= MaxTraceLines {
			return nil, fmt.Errorf("trace has more than %d requests", MaxTraceLines)
		}
		var q Request
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&q); err != nil || dec.More() {
			return nil, fmt.Errorf("line %d: invalid request", ln)
		}
		if q.AtMs < 0 || q.AtMs > MaxAtMs || q.PromptTokens < 0 || q.PromptTokens > MaxTokens ||
			q.OutTokens < 0 || q.OutTokens > MaxTokens || !validLabel(q.Tenant) || !validLabel(q.Model) {
			return nil, fmt.Errorf("line %d: field out of range", ln)
		}
		if _, ok := tenants[q.Tenant]; !ok {
			if len(tenants) >= MaxTenants {
				return nil, fmt.Errorf("more than %d distinct tenants", MaxTenants)
			}
			tenants[q.Tenant] = struct{}{}
		}
		out = append(out, q)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("line %d: longer than %d bytes", ln+1, MaxLineBytes)
		}
		return nil, fmt.Errorf("trace: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("trace has no requests")
	}
	return out, nil
}

// Metrics is the simulator output. All times are milliseconds.
type Metrics struct {
	Requests     int       `json:"requests"`
	LatencyP50Ms float64   `json:"latency_p50_ms"`
	LatencyP95Ms float64   `json:"latency_p95_ms"`
	WaitP50Ms    float64   `json:"wait_p50_ms"`
	WaitP95Ms    float64   `json:"wait_p95_ms"`
	Utilisation  float64   `json:"utilisation"`      // busy slot-time / (slots x makespan), fleet mean
	NodeUtil     []float64 `json:"node_utilisation"` // per node
	Fairness     float64   `json:"fairness_jain"`    // Jain index of per-tenant mean slowdown, 1 = equal
	MakespanMs   int64     `json:"makespan_ms"`
	Reloads      int       `json:"reloads"` // model switches on a node that already held another model (EV-4 metric)
	Weights      Weights   `json:"weights"`
}

type endHeap []int64

func (h endHeap) Len() int           { return len(h) }
func (h endHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h endHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *endHeap) Push(x any)        { *h = append(*h, x.(int64)) }
func (h *endHeap) Pop() any          { o := *h; v := o[len(o)-1]; *h = o[:len(o)-1]; return v }

type nodeState struct {
	slots    []int64 // free time per slot
	ends     endHeap // end times of unfinished jobs (inflight count)
	resident string
	busy     float64
}

// Simulate replays trace against fleet with weights w. Requests are processed in arrival order (stable sort by
// at_ms, so ties keep file order); each goes to the highest-scoring node (ties: lowest index) and waits in that
// node's FIFO until a slot frees. Pure and deterministic. Security: refuses inputs whose requests x nodes exceeds
// MaxWork (CWE-400); caller supplies inputs already validated by the Parse functions, and Simulate re-validates
// weights and fleet so direct callers cannot bypass them.
func Simulate(trace []Request, fleet Fleet, w Weights) (Metrics, error) {
	if err := w.Validate(); err != nil {
		return Metrics{}, err
	}
	if err := fleet.Validate(); err != nil {
		return Metrics{}, err
	}
	if len(trace) == 0 || len(trace) > MaxTraceLines {
		return Metrics{}, fmt.Errorf("trace needs 1..%d requests", MaxTraceLines)
	}
	if int64(len(trace))*int64(len(fleet.Nodes)) > MaxWork {
		return Metrics{}, errors.New("trace x fleet exceeds the work cap")
	}
	reqs := append([]Request(nil), trace...)
	sortByAt(reqs)

	maxSpeed := 0.0
	minRTT := math.MaxFloat64
	st := make([]nodeState, len(fleet.Nodes))
	for i, n := range fleet.Nodes {
		st[i].slots = make([]int64, n.Slots)
		maxSpeed = math.Max(maxSpeed, n.DecodeTPS)
		minRTT = math.Min(minRTT, n.RTTMs)
	}
	lat := make([]float64, 0, len(reqs))
	wait := make([]float64, 0, len(reqs))
	type agg struct {
		sum float64
		n   int
	}
	ten := map[string]*agg{}
	var makespan int64
	reloads := 0

	for _, q := range reqs {
		now := q.AtMs
		best, bestScore := 0, math.Inf(-1)
		for i := range st {
			for len(st[i].ends) > 0 && st[i].ends[0] <= now { // SECURITY: bounded heap, one pop per finished job
				heap.Pop(&st[i].ends)
			}
			n := fleet.Nodes[i]
			inflight := float64(len(st[i].ends))
			s := w.Queue / (1 + inflight)
			s += w.Speed * n.DecodeTPS / maxSpeed
			free := math.Max(0, 1-inflight/float64(n.Slots))
			s += w.Headroom * free
			if q.Model != "" && st[i].resident == q.Model {
				s += w.Affinity
			}
			s += w.Health * (1 - n.FailRate)
			s += w.Latency * (minRTT + 1) / (n.RTTMs + 1)
			if s > bestScore { // strict >: lowest index wins ties (determinism)
				best, bestScore = i, s
			}
		}
		n, s := fleet.Nodes[best], &st[best]
		k := 0
		for j := range s.slots {
			if s.slots[j] < s.slots[k] {
				k = j
			}
		}
		start := now
		if s.slots[k] > start {
			start = s.slots[k]
		}
		svc := n.RTTMs + 1000*float64(q.PromptTokens)/n.PrefillTPS + 1000*float64(q.OutTokens)/n.DecodeTPS
		if q.Model != "" && s.resident != q.Model {
			if s.resident != "" {
				svc += n.LoadMs
				reloads++ // EV-4: count every costly switch
			}
			s.resident = q.Model
		}
		svcMs := int64(math.Ceil(svc))
		end := start + svcMs
		s.slots[k] = end
		heap.Push(&s.ends, end)
		s.busy += float64(svcMs)
		if end > makespan {
			makespan = end
		}
		w1 := float64(start - now)
		wait = append(wait, w1)
		lat = append(lat, w1+float64(svcMs))
		a := ten[q.Tenant]
		if a == nil {
			a = &agg{}
			ten[q.Tenant] = a
		}
		a.sum += (w1 + float64(svcMs)) / math.Max(1, float64(svcMs)) // slowdown >= 1
		a.n++
	}

	m := Metrics{Requests: len(reqs), MakespanMs: makespan, Reloads: reloads, Weights: w}
	m.LatencyP50Ms, m.LatencyP95Ms = pct(lat, 50), pct(lat, 95)
	m.WaitP50Ms, m.WaitP95Ms = pct(wait, 50), pct(wait, 95)
	span := float64(makespan - reqs[0].AtMs)
	if span < 1 {
		span = 1
	}
	var tot, cap float64
	for i := range st {
		c := span * float64(fleet.Nodes[i].Slots)
		m.NodeUtil = append(m.NodeUtil, round(math.Min(1, st[i].busy/c)))
		tot += st[i].busy
		cap += c
	}
	m.Utilisation = round(math.Min(1, tot/cap))
	// Jain index over tenants in sorted-name order (map order must not leak into float sums).
	names := make([]string, 0, len(ten))
	for k := range ten {
		names = append(names, k)
	}
	sort.Strings(names)
	var sx, sx2 float64
	for _, k := range names {
		x := ten[k].sum / float64(ten[k].n)
		sx += x
		sx2 += x * x
	}
	m.Fairness = round(sx * sx / (float64(len(names)) * sx2))
	m.LatencyP50Ms, m.LatencyP95Ms = round(m.LatencyP50Ms), round(m.LatencyP95Ms)
	m.WaitP50Ms, m.WaitP95Ms = round(m.WaitP50Ms), round(m.WaitP95Ms)
	return m, nil
}

// pct is the nearest-rank percentile of v (v is sorted in place; callers pass throwaway slices).
func pct(v []float64, p int) float64 {
	sort.Float64s(v)
	i := (len(v)*p + 99) / 100
	if i < 1 {
		i = 1
	}
	return v[i-1]
}

func round(f float64) float64 { return math.Round(f*1e4) / 1e4 }

// sortByAt orders requests by arrival time, stable so ties keep input order.
func sortByAt(r []Request) { sort.SliceStable(r, func(i, j int) bool { return r[i].AtMs < r[j].AtMs }) }
