package gateway

// train_demand.go -- which kinds of tasks the network's models fail at most (row DST-10c of
// docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md), served as GET /v1/training/demand.
//
// Purpose: nexus-engine's `nexus-runtime distil-auto` can train the skill that saves the most work first. It needs the
// share of tasks per class and how often each tier passes; the climb-best ladder (climb_best.go, ADR-052) already counts
// both from test results that the gateway validated itself.
//
// Inputs / trust boundaries: the counters of climb_best.go (this gateway's own); no request input.
// Outputs: shares and pass rates per task class, rounded; no counts, no keys, no text.
//
// Security controls: CWE-359 (a class is listed only from trainDemandMin results on, and everything is rounded to a
// hundredth, so single runs cannot be read out), CWE-369 (no division by zero). It is a hint for the order of training:
// a wrong number can delay a lesson, never start or allow one.
// Dependencies: Go standard library only.

import (
	"math"
	"sort"
)

// trainDemandMin is how many results a task class needs before it is listed.
const trainDemandMin = 50

// trainDemand is the answer of GET /v1/training/demand.
func trainDemand() Map {
	round := func(v float64) float64 { return math.Round(v*100) / 100 }
	climbBestMu.Lock()
	defer climbBestMu.Unlock()
	total := map[string]float64{}
	all := 0.0
	for class, tiers := range climbBestStats {
		n := 0.0
		for _, c := range tiers {
			n += c.pass + c.fail
		}
		if n >= trainDemandMin {
			total[class] = n
			all += n
		}
	}
	names := make([]string, 0, len(total))
	for class := range total {
		names = append(names, class)
	}
	sort.Strings(names)
	data := []Map{}
	for _, class := range names {
		tiers := make([]string, 0, len(climbBestStats[class]))
		for t := range climbBestStats[class] {
			tiers = append(tiers, t)
		}
		sort.Strings(tiers)
		rows := []Map{}
		for _, t := range tiers {
			if c := climbBestStats[class][t]; c.pass+c.fail >= trainDemandMin {
				rows = append(rows, Map{"tier": t, "pass": round(c.pass / (c.pass + c.fail))})
			}
		}
		data = append(data, Map{"task_class": class, "share": round(total[class] / all), "tiers": rows})
	}
	return Map{"object": "list", "data": data, "min_results": trainDemandMin}
}
