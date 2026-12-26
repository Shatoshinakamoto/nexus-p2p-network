package gateway

// fit_routing.go — NR-15: route on measured fit cards instead of engine labels (arena-nexus-engine P2P-AI/08,
// nexus-engine RTM-19 / `nexus-fit --json`). A node may send a `fit_card` with its capabilities: per model, the
// decode and prefill rates it predicts or measured itself. The gateway also measures every (node, model) pair from
// real jobs. With GATEWAY_FIT_ROUTING=on, each tier of the planned list is reordered by the predicted completion
// time of this request
//
//	T(node) = wait + prompt_tokens / prefill_rate + out_tokens / decode_rate,   wait = inflight * out_tokens / decode
//
// where the gateway's own measurement replaces the card after fitMinSamples jobs, and a card whose claim the first
// measured jobs undercut by more than 20 % is discounted to the measured rate ("predictions screen, measurements
// decide"). Nodes with no rate at all get the tier's median T, so a new node is neither starved nor favoured.
//
// Route: GET /v1/admin/fit (admin) -> per node and model: claimed rates, measured rates, samples, discounted.
//
// Security: a card is a bounded, allow-listed claim (CWE-20, CWE-400: 64 models, rates in range); it only reorders
// nodes inside a tier after every trust and licence filter, so it grants nothing (NIST AC-4, AC-6); an overstated
// claim is caught by the gateway's own timing and discounted, and predicted rates are never shown as measured (the
// admin view keeps the two apart); no card field is logged. Dependencies: Go standard library only.

import (
	"math"
	"net/http"
	"sort"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
)

const (
	fitMaxModels   = registry.FitMaxModels
	fitMinSamples  = registry.FitMinSamples
	fitDiscountAt  = registry.FitDiscountAt
	fitDefaultOut  = registry.FitDefaultOut
	fitMaxDecode   = registry.FitMaxDecode
	fitMaxPrefill  = registry.FitMaxPrefill
	fitMaxObserved = registry.FitMaxObserved
)

type (
	fitClaim = registry.FitClaim
	fitCard  = registry.FitCard
	fitObs   = registry.FitObs
)

func parseFitCard(v any) *fitCard {
	return registry.ParseFitCard(v)
}

// fitRoutingOn reports whether GATEWAY_FIT_ROUTING=on.
func (f FabricConfig) fitRoutingOn() bool { return f.FitRouting == "on" }

// fitObserveLocked records a finished job's decode rate for (n, model). Caller holds r.mu.
func fitObserveLocked(n *Node, model string, tps float64) {
	if model == "" || !(tps > 0 && tps <= fitMaxDecode) {
		return
	}
	if n.fitSeen == nil {
		n.fitSeen = map[string]*fitObs{}
	}
	o := n.fitSeen[model]
	if o == nil {
		if len(n.fitSeen) >= fitMaxObserved {
			return // SECURITY: bounded per node (CWE-400)
		}
		o = &fitObs{}
		n.fitSeen[model] = o
	}
	if o.Samples == 0 {
		o.DecodeTPS = tps
	} else {
		o.DecodeTPS = (1-ewmaAlpha)*o.DecodeTPS + ewmaAlpha*tps
	}
	o.Samples++
}

// fitRates returns the decode and prefill rates the router uses for (n, model), where they came from, and whether
// the card was discounted. Caller holds r.mu.
func fitRates(n *Node, model string) (decode, prefill float64, source string, discounted bool) {
	var claim fitClaim
	hasClaim := false
	if n.Fit != nil {
		claim, hasClaim = n.Fit.Models[model]
	}
	obs := n.fitSeen[model]
	switch {
	case obs != nil && obs.Samples >= fitMinSamples:
		decode, source = obs.DecodeTPS, "measured"
	case hasClaim && obs != nil && obs.DecodeTPS < fitDiscountAt*claim.DecodeTPS:
		decode, source, discounted = obs.DecodeTPS, "measured", true // overstated card (P2P-AI/08 section 2)
	case hasClaim && claim.SignedBy != "":
		decode, source = claim.DecodeTPS, "signed" // a pinned signer's measured card (fit_signed.go)
	case hasClaim:
		decode, source = claim.DecodeTPS, "card"
	case n.sched.TPS > 0:
		decode, source = n.sched.TPS, "node"
	}
	if hasClaim {
		prefill = claim.PrefillTPS
		if decode > 0 && claim.DecodeTPS > 0 && decode < claim.DecodeTPS {
			prefill *= decode / claim.DecodeTPS // scale the prefill claim down with a discounted decode
		}
	}
	return decode, prefill, source, discounted
}

// fitTime is the predicted completion time in seconds, or NaN when no rate is known. Caller holds r.mu.
func fitTime(n *Node, model string, prompt, out int, host map[string]int) float64 {
	decode, prefill, _, _ := fitRates(n, model)
	if decode <= 0 {
		return math.NaN()
	}
	// NR-15 host budget: work in flight on every node of the same machine shares its bandwidth (fit_host.go).
	t := float64(out)/decode + float64(fitInflightOf(n, host))*float64(out)/decode
	if prefill > 0 {
		t += float64(prompt) / prefill
	}
	return t
}

// fitOrder reorders each contiguous same-tier run of finals by fitTime, stably. Caller holds r.mu.
func fitOrder(finals []*Node, model string, prompt, out int, host map[string]int) []*Node {
	out2 := append([]*Node(nil), finals...)
	for i := 0; i < len(out2); {
		j := i + 1
		for j < len(out2) && out2[j].Cluster == out2[i].Cluster {
			j++
		}
		if j-i > 1 {
			tier := out2[i:j]
			ts := make(map[*Node]float64, len(tier))
			known := []float64{}
			for _, n := range tier {
				ts[n] = fitTime(n, model, prompt, out, host)
				if !math.IsNaN(ts[n]) {
					known = append(known, ts[n])
				}
			}
			if len(known) > 0 {
				sort.Float64s(known)
				med := known[len(known)/2]
				if len(known)%2 == 0 {
					med = (known[len(known)/2-1] + med) / 2
				}
				for n, t := range ts {
					if math.IsNaN(t) {
						ts[n] = med // a node without any rate gets the tier's median: not starved, not favoured
					}
				}
				sort.SliceStable(tier, func(a, b int) bool { return ts[tier[a]] < ts[tier[b]] })
			}
		}
		i = j
	}
	return out2
}

// fitRoute applies fit routing to finals for request c when GATEWAY_FIT_ROUTING=on (else finals unchanged).
func (g *Gateway) fitRoute(c *Canon, finals []*Node) []*Node {
	if !g.Cfg.Fabric.fitRoutingOn() || len(finals) < 2 {
		return finals
	}
	out := fitDefaultOut
	if v, ok := c.Options["num_predict"].(float64); ok && v >= 1 && v <= 1e6 {
		out = int(v)
	}
	prompt := EstimateTokens(msgText(c.Messages))
	var ordered []*Node
	g.Reg.View(func(v RegView) { // ADR-051 R-1: node fields are read under the registry lock
		ordered = fitOrder(finals, c.Model, prompt, out, fitHostInflight(v.Nodes()))
	})
	return ordered
}

// handleFitView is GET /v1/admin/fit: claimed and measured rates per node and model, kept apart.
func (g *Gateway) handleFitView(w http.ResponseWriter, r *http.Request) *apiErr {
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	nodes := []Map{}
	g.Reg.View(func(v RegView) { // ADR-051 R-1: node fields are read under the registry lock; the reply is sent after
		for _, n := range v.Nodes() {
			models := map[string]bool{}
			if n.Fit != nil {
				for m := range n.Fit.Models {
					models[m] = true
				}
			}
			for m := range n.fitSeen {
				models[m] = true
			}
			if len(models) == 0 {
				continue
			}
			rows := []Map{}
			for m := range models {
				row := Map{"model": m}
				if n.Fit != nil {
					if c, ok := n.Fit.Models[m]; ok {
						row["claimed_decode_tps"], row["claimed_prefill_tps"] = round2(c.DecodeTPS), round2(c.PrefillTPS)
						if c.SignedBy != "" {
							row["signed_by"] = c.SignedBy // key id only, never the card (CWE-532)
							if c.ModelMatch != "" {
								row["model_match"] = c.ModelMatch
							}
						}
					}
				}
				if o := n.fitSeen[m]; o != nil {
					row["measured_decode_tps"], row["samples"] = round2(o.DecodeTPS), o.Samples
				}
				dec, _, src, disc := fitRates(n, m)
				row["used_decode_tps"], row["source"], row["discounted"] = round2(dec), src, disc
				rows = append(rows, row)
			}
			sort.Slice(rows, func(a, b int) bool { return rows[a]["model"].(string) < rows[b]["model"].(string) })
			nodes = append(nodes, Map{"node": n.Name, "tier": n.Cluster, "models": rows})
		}
	})
	send(w, 200, Map{"enabled": g.Cfg.Fabric.fitRoutingOn(), "nodes": nodes}, nil)
	return nil
}
