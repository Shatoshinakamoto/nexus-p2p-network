package main

// sub.go -- sched-replay subcommands: search (EV-2), costmodel (EV-3), evict (EV-4).
// Security: same posture as main.go. Local files only, all parsed by size- and range-checked parsers
// (CWE-20, CWE-400); flag values are range-checked by the library (lambda, generations, capacity, sigma);
// writes only stdout, plus the single --out file for costmodel (created 0600, O_EXCL so an existing file is never
// overwritten or followed through a symlink race, CWE-59/CWE-367). Output is proposal input, never applied.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/costmodel"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/evict"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/replay"
)

func loadTrace(p string) ([]replay.Request, error) {
	f, err := open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return replay.ParseTrace(f)
}

func printJSON(out io.Writer, v any) {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func runSearch(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("sched-replay search", flag.ContinueOnError)
	fs.SetOutput(errw)
	tracePath := fs.String("trace", "", "JSONL trace")
	fleetPath := fs.String("fleet", "", "optional fleet JSON")
	seed := fs.Int64("seed", 1, "explicit RNG seed (reproducible; not security-relevant)")
	lambda := fs.Int("lambda", 8, "children per generation (1..64)")
	gens := fs.Int("generations", 30, "generations (1..200)")
	sigma := fs.Float64("sigma", 5, "initial mutation step in weight units (0..100]")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tracePath == "" {
		fmt.Fprintln(errw, "usage: sched-replay search --trace FILE [--fleet FILE] [--seed N] [--lambda N] [--generations N] [--sigma X] [--json]")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(errw, "sched-replay:", err); return 1 }
	trace, err := loadTrace(*tracePath)
	if err != nil {
		return fail(err)
	}
	fleet := replay.DefaultFleet()
	if *fleetPath != "" {
		ff, err := open(*fleetPath)
		if err != nil {
			return fail(err)
		}
		defer ff.Close()
		if fleet, err = replay.ParseFleet(ff); err != nil {
			return fail(err)
		}
	}
	r, err := replay.Search(trace, fleet, replay.DefaultWeights(),
		replay.ESConfig{Seed: *seed, Lambda: *lambda, Generations: *gens, Sigma: *sigma})
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		printJSON(out, r)
		return 0
	}
	fmt.Fprintf(out, "evaluations %d  train %d  held-out %d  seed %d\n", r.Evaluations, r.TrainRecords, r.HeldRecords, r.Seed)
	fmt.Fprintf(out, "held-out p95 baseline %.0f ms -> best %.0f ms\n", r.HeldBase.LatencyP95Ms, r.HeldBest.LatencyP95Ms)
	fmt.Fprintf(out, "accepted=%v (%s)\nproposed weights: %+v\n(proposal only; not applied to any gateway)\n", r.Accepted, r.Reason, r.Proposed)
	return 0
}

func runCost(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("sched-replay costmodel", flag.ContinueOnError)
	fs.SetOutput(errw)
	samples := fs.String("samples", "", "JSONL samples (prompt_tokens, model_size_b, node_tps, latency_ms)")
	outPath := fs.String("out", "", "write model JSON here (new file, mode 0600); default stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *samples == "" {
		fmt.Fprintln(errw, "usage: sched-replay costmodel --samples FILE [--out model.json]")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(errw, "sched-replay:", err); return 1 }
	f, err := open(*samples)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	ss, err := costmodel.ParseSamples(f)
	if err != nil {
		return fail(err)
	}
	m, err := costmodel.Train(ss)
	if err != nil {
		return fail(err)
	}
	w := out
	if *outPath != "" {
		of, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(err)
		}
		defer of.Close()
		w = of
		defer fmt.Fprintf(out, "model saved; held-out MAE %.1f ms RMSE %.1f ms MAPE %.3f (mean-baseline MAE %.1f ms)\n",
			m.Eval.MAEMs, m.Eval.RMSEMs, m.Eval.MAPE, m.Eval.BaseMAE)
	}
	if err := m.Save(w); err != nil {
		return fail(err)
	}
	return 0
}

func runEvict(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("sched-replay evict", flag.ContinueOnError)
	fs.SetOutput(errw)
	tracePath := fs.String("trace", "", "JSONL trace (model field used)")
	k := fs.Int("capacity", 2, "resident models per node (1..64)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tracePath == "" {
		fmt.Fprintln(errw, "usage: sched-replay evict --trace FILE [--capacity K] [--json]")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(errw, "sched-replay:", err); return 1 }
	trace, err := loadTrace(*tracePath)
	if err != nil {
		return fail(err)
	}
	rep, err := evict.Compare(evict.Sequence(trace), *k, 0.7)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		printJSON(out, rep)
		return 0
	}
	fmt.Fprintf(out, "held-out reloads (cold loads): lru %d (%d)  belady %d (%d)  learned %d (%d)  learned<lru=%v\n",
		rep.LRU.Reload, rep.LRU.Cold, rep.Belady.Reload, rep.Belady.Cold, rep.Learned.Reload, rep.Learned.Cold, rep.LearnedBeatsLRU)
	return 0
}
