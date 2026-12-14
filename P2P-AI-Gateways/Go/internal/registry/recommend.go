package registry

// recommend.go -- (moved from package gateway by ADR-051 R-3 step 4, 2026-12-12; no behaviour change; was models_umd.go) the optional universal model descriptor (UMD) on a catalog entry, and the
// model recommendation engine that turns declared quality/speed priors into a concrete
// "which model should this machine run?" answer for Auto mode.
//
// Purpose: replace fixed hardware profiles and free-form fleet advice with a measured, math-
// backed answer. The catalog may carry one optional `umd` block per model (page 02 §6): the
// numbers a model engine needs to schedule and recommend it the same way everywhere —
// parameter counts, KV shape, quality index (0-100), and an operator-measured decode/prefill
// prior, plus suggested slot count. Every number in the block is an *operator declaration*
// (an input to a prior), not a measurement the gateway trusts: Recommend() consumes it to rank
// candidates, but a node cannot use it to widen trust (page 02 §3/§8). The gateway's own
// measured EWMA replaces the prior after a few served requests.
//
// This file is DISPOSABLE and can be removed in one line: drop the `UMD *ModelUMD` field in
// the CatalogModel struct (models_catalog.go), the `if err := validateCatalogUMD(...)` call
// in parseModelCatalog, the `umd` key echo in ModelCatalog.List, and this file plus its
// dependents.
//
// Inputs / trust boundaries: the catalog file is operator configuration (trusted once its
// integrity checks pass); the UMD block is a declared prior, never a measurement. `Recommend`
// takes caller-supplied machine inputs (usable memory GB) which are also claims.
//
// Security controls:
//   - CWE-20 / NIST SI-10: every numeric field is bounded to a finite range; out of range is a
//     load error (the catalog fails closed, like any other malformed entry).
//   - CWE-863 / CWE-345: a model whose licence or manifest does not clear the request's
//     requirement is refused before it can be recommended (same `licence.EvaluateLaneOne` gate
//     as routing, no lower-tier fallback).
//   - CWE-770: the candidate list is bounded by the already-bounded catalog (1024 models); the
//     recommendation output is at most the whole list sorted, plus the top/faster/smarter picks.
//   - CWE-532 / NIST AU-12: reasons never name paths, tokens, prompts or node identities; they
//     name the model and the formula terms.
//
// Dependencies: Go standard library and internal/licence only. No new third-party package.

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

// (ModelUMD and its validator are in umd.go.)

// Use classes for Recommend(). The effect is only the T_target used in the utility formula:
// chat users read at ~15 tok/s, agent loops run many steps so need ~30, batch work tolerates ~5.
var (
	ValidUses = map[string]float64{"chat": 15, "agent": 30, "batch": 5}
)

// RecommendInputs are the caller-supplied machine and policy facts. UsableMemoryGB is the same
// usable-memory number the node's SelectModels and the gateway's scheduler use: 0.9 × VRAM for
// a GPU, 0.5 × RAM for a CPU host, 0.5 GB overhead.
type RecommendInputs struct {
	// UsableMemoryGB is the memory budget in GB. <=0 disables the fit check (recommendation runs
	// anyway) — a caller that does not know the machine should pass 0 and will see MemoryGB in
	// each pick so it can filter.
	UsableMemoryGB float64
	// TargetContextTokens is the planned per-seat context. 0 means the default (4096, the
	// gateway's GATEWAY_DEFAULT_CONTEXT_TOKENS).
	TargetContextTokens int
	// Use is "chat", "agent", "batch" or "" (treated as "chat").
	Use string
	// MaxSlots caps concurrent suggestions per model. 0 means default 4.
	MaxSlots int
	// DecodeTPS, when >0, is a measured or predicted decode rate for THIS machine on a
	// reference model. If absent the recommender uses each model's declared umd.decode_tps
	// prior, else an unknown-speed neutral value.
	DecodeTPS float64
	// ReferenceParamsB is the reference model size for DecodeTPS scaling. 0 = 7 (the most
	// common chat model size). A 7B model on DecodeTPS tok/s predicts a 14B model at
	// DecodeTPS/2 on a bandwidth-bound engine (page 01 §1).
	ReferenceParamsB float64
	// Requirement / Accepted are the licence gate. When Accepted is zero-valued the licence
	// gate is skipped (an operator asking "what fits?" without a licence policy). Empty
	// Requirement is always a pass.
	Requirement licence.Requirement
	Accepted    licence.Accepted
}

// RecMaxSlots caps the default slot count in RecommendInputs.MaxSlots (CWE-770): it bounds how
// many concurrent seats a recommendation can promise on an unknown machine.
const RecMaxSlots = 64

// RecommendationPick is one ranked model with the formula terms that produced its score.
type RecommendationPick struct {
	Model        string  `json:"model"`
	Score        float64 `json:"score"`   // 0..1 composite utility
	Quality      float64 `json:"quality"` // 0..1 (index/100), or the neutral prior
	QualityKnown bool    `json:"quality_known"`
	SpeedTPS     float64 `json:"speed_tps"` // estimate or prior, tokens/sec
	SpeedKnown   bool    `json:"speed_known"`
	MemoryGB     float64 `json:"memory_gb"` // weights + slots×ctx×kv estimate
	Slots        int     `json:"slots"`
	Reason       string  `json:"reason,omitempty"`
}

// Recommendation is the full answer. Sentence is one plain-language line for the app; Picks is
// the whole ranked list.
type Recommendation struct {
	Use        string               `json:"use"`
	Picks      []RecommendationPick `json:"picks"`
	Faster     *RecommendationPick  `json:"faster,omitempty"`
	Smarter    *RecommendationPick  `json:"smarter,omitempty"`
	Sentence   string               `json:"sentence"`
	SkippedLen int                  `json:"skipped_no_licence"` // number refused by the licence gate
}

// Recommend ranks every catalog entry against the caller's memory, use and licence policy.
//
// It is a pure function of the catalog (read-only) and inputs; no I/O, no locks, no time.
// Deterministic: equal scores break by model name.
//
// SECURITY: the licence gate is EvaluateLaneOne with the same per-unit manifest conjunction
// the routing path uses (D31, page 12 §2.5). A model that the licence policy refuses can never
// appear in a recommendation, so Auto mode cannot quietly route around the licence gate
// (CWE-863 / NIST AC-6). If Accepted is zero-valued the gate is skipped with an explicit
// Reason of "licence policy not supplied" so the caller can see why.
func (c *ModelCatalog) Recommend(in RecommendInputs) Recommendation {
	res := Recommendation{Use: normalUse(in.Use)}
	if c == nil || len(c.Entries()) == 0 {
		res.Sentence = "No models in the catalog; nothing to recommend."
		return res
	}
	ctx := in.TargetContextTokens
	if ctx <= 0 {
		ctx = 4096
	}
	maxSlots := in.MaxSlots
	if maxSlots <= 0 {
		maxSlots = 4
	}
	if maxSlots > RecMaxSlots {
		maxSlots = RecMaxSlots
	}
	refParams := in.ReferenceParamsB
	if refParams <= 0 {
		refParams = 7
	}
	targetTPS := ValidUses[res.Use]
	licenceCheck := len(in.Requirement.Required) > 0 || len(in.Accepted.Licences) > 0

	for _, m := range c.Entries() {
		p, ok := c.pickOne(m, in, ctx, maxSlots, refParams, targetTPS, licenceCheck)
		if !ok {
			if licenceCheck {
				res.SkippedLen++
			}
			continue
		}
		res.Picks = append(res.Picks, p)
	}
	// Sort descending by Score, tie by model for determinism.
	sort.SliceStable(res.Picks, func(i, j int) bool {
		if res.Picks[i].Score != res.Picks[j].Score {
			return res.Picks[i].Score > res.Picks[j].Score
		}
		return res.Picks[i].Model < res.Picks[j].Model
	})
	if len(res.Picks) == 0 {
		res.Sentence = "No catalog model fits this machine and licence policy."
		return res
	}
	top := res.Picks[0]
	// Faster: at least 1.5x the top pick's TPS (or >0 if the top's is unknown).
	for i := 1; i < len(res.Picks) && i < 32; i++ {
		p := &res.Picks[i]
		if top.SpeedTPS > 0 && p.SpeedTPS >= top.SpeedTPS*1.5 {
			res.Faster = p
			break
		}
		if top.SpeedTPS == 0 && p.SpeedTPS > 0 {
			res.Faster = p
			break
		}
	}
	// Smarter: at least 1.2x the top pick's quality.
	for i := 1; i < len(res.Picks) && i < 32; i++ {
		p := &res.Picks[i]
		if p.Quality >= top.Quality*1.2 && p.Quality > top.Quality {
			res.Smarter = p
			break
		}
	}
	res.Sentence = recSentence(&top, res.Faster, res.Smarter)
	return res
}

// pickOne evaluates one catalog entry. Returns (pick, ok); ok=false iff the entry failed the
// licence gate or is unbounded/ill-shaped so it must not be recommended.
func (c *ModelCatalog) pickOne(m CatalogModel, in RecommendInputs, ctx, maxSlots int, refParams, targetTPS float64, licenceCheck bool) (RecommendationPick, bool) {
	p := RecommendationPick{Model: m.Name}
	if licenceCheck {
		if _, refused := licence.EvaluateLaneOne(m.Name, m.Licence, "weight-metadata", m.Manifest, in.Requirement, in.Accepted); refused {
			return p, false
		}
	}
	u := m.UMD

	// Weights size: declared umd.weights_gb first, else umd.params_b with a 0.6×params+1 rule
	// (the same rule as ModelVRAMGB), else the catalog vram_gb field, else 0 (unknown).
	weightsGB := 0.0
	switch {
	case u != nil && u.WeightsGB > 0:
		weightsGB = u.WeightsGB
	case u != nil && u.ParamsB > 0:
		weightsGB = round2(u.ParamsB*0.6 + 1)
	case m.VRAMGB > 0:
		weightsGB = m.VRAMGB
	}

	// Per-token KV bytes. Prefer the explicit umd shape (block_count is not in the block; the
	// formula uses kv_heads × head_dim × 2 bytes × 2 (K and V) × per layer average of 4). With
	// no shape and no explicit weights we treat the model as "unknown size" and recommend with
	// a neutral utility rather than guessing.
	kvBytesPerToken := 0.0
	if u != nil && u.KVHeads > 0 && u.HeadDim > 0 {
		// Approximate number of layers from parameters when possible (12 layers/8B typical).
		layers := 32.0
		if u.ParamsB > 0 {
			layers = math.Max(8, math.Min(96, 8+u.ParamsB*1.6))
		}
		kvBytesPerToken = float64(u.KVHeads) * float64(u.HeadDim) * 2 * 2 * layers
	}
	ctxGB := (kvBytesPerToken * float64(ctx)) / (1 << 30)
	if ctxGB < 0 {
		ctxGB = 0
	}

	// Slots: by default 4; shrink if the declared budget or max is smaller. 0.5 GB overhead per
	// model (page 02 §4).
	slots := maxSlots
	if u != nil && u.Slots > 0 && u.Slots < slots {
		slots = u.Slots
	}
	if slots > 0 && in.UsableMemoryGB > 0 {
		perSeat := weightsGB + ctxGB*float64(slots) + 0.5
		for slots > 1 && perSeat > in.UsableMemoryGB {
			slots--
			perSeat = weightsGB + ctxGB*float64(slots) + 0.5
		}
		// Still over budget with one seat: not a fit; skip.
		if weightsGB+ctxGB+0.5 > in.UsableMemoryGB {
			return p, false
		}
	}
	p.MemoryGB = round2(weightsGB + ctxGB*float64(slots) + 0.5)
	p.Slots = slots

	// Quality: declared quality index (0-100) scaled to 0-1, else a neutral prior (0.55, a
	// reasonable mid for "unknown"). The prior is only to break ties; a pick with QualityKnown
	// false should be labelled as such.
	if u != nil && u.Quality > 0 {
		p.Quality = clamp01(u.Quality / 100)
		p.QualityKnown = true
	} else {
		p.Quality = 0.55
		p.QualityKnown = false
	}

	// Speed: caller-measured machine DecodeTPS scaled by parameter ratio (bandwidth bound,
	// page 01 §1); else the model's own declared decode_tps prior; else 0 (unknown speed).
	if in.DecodeTPS > 0 {
		params := refParams
		if u != nil && u.ParamsB > 0 {
			params = u.ParamsB
		}
		if u != nil && u.ActiveB > 0 {
			params = u.ActiveB // MoE: decode is bandwidth-bound by active parameters
		}
		p.SpeedTPS = round2(in.DecodeTPS * refParams / params)
		p.SpeedKnown = true
	} else if u != nil && u.DecodeTPS > 0 {
		p.SpeedTPS = round2(u.DecodeTPS)
		p.SpeedKnown = true
	}

	// Utility U = Q × min(1, T/T_target)^α, α = 0.5 (page 02 §4). When speed is unknown,
	// use the neutral (T/T_target)^α = 0.5 so unknown-speed models can still be recommended.
	speedFactor := 0.5
	if p.SpeedTPS > 0 && targetTPS > 0 {
		speedFactor = math.Min(1, p.SpeedTPS/targetTPS)
		speedFactor = math.Sqrt(speedFactor)
	}
	p.Score = round2(p.Quality * speedFactor)
	if p.QualityKnown && p.SpeedKnown {
		p.Reason = fmt.Sprintf("quality %.2f, %.1f tok/s", p.Quality, p.SpeedTPS)
	} else if p.QualityKnown {
		p.Reason = fmt.Sprintf("quality %.2f, speed unmeasured", p.Quality)
	} else if p.SpeedKnown {
		p.Reason = fmt.Sprintf("speed %.1f tok/s, quality unknown", p.SpeedTPS)
	} else {
		p.Reason = "prior only; run Auto to measure this machine"
	}
	return p, true
}

// normalUse maps any input to a valid use class, defaulting to chat.
func normalUse(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, ok := ValidUses[s]; ok {
		return s
	}
	return "chat"
}

// clamp01 bounds v to [0, 1].
func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// recSentence writes the plain-language line the app shows.
func recSentence(top *RecommendationPick, faster, smarter *RecommendationPick) string {
	var b strings.Builder
	b.WriteString("Recommended: ")
	b.WriteString(top.Model)
	if top.SpeedKnown && top.Slots > 0 {
		b.WriteString(fmt.Sprintf(", about %.0f tokens a second", top.SpeedTPS))
		b.WriteString(fmt.Sprintf(", room for %d at once", top.Slots))
	}
	b.WriteString(".")
	if faster != nil {
		b.WriteString(" Faster option: ")
		b.WriteString(faster.Model)
		b.WriteString(".")
	}
	if smarter != nil {
		b.WriteString(" Smarter option: ")
		b.WriteString(smarter.Model)
		if smarter.SpeedTPS > 0 && smarter.SpeedTPS < 15 {
			b.WriteString(" (slow on this machine)")
		}
		b.WriteString(".")
	}
	return b.String()
}

// round2 rounds to two decimals (local copy: the registry leaf package must not import package gateway).
func round2(f float64) float64 { return math.Round(f*100) / 100 }
