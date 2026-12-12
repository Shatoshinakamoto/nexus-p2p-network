// Command sched-replay replays a recorded request trace against a scheduler-weights vector and prints latency,
// queue wait, utilisation and fairness (EV-1, PRC-G-29; internal/sched/replay).
//
// Usage:
//
//	sched-replay --trace trace.jsonl --weights w.json [--fleet fleet.json] [--baseline] [--json]
//	sched-replay search    --trace T [--fleet F] [--seed N] [--lambda N] [--generations N] [--sigma X] [--json]   (EV-2)
//	sched-replay costmodel --samples S.jsonl [--out model.json]                                                   (EV-3)
//	sched-replay evict     --trace T [--capacity K] [--json]                                                      (EV-4)
//
// Exit codes: 0 report printed, 1 bad input, 2 bad flags.
// Security: reads local files only, all size- and range-checked by the parsers (CWE-20, CWE-400); no network,
// writes only stdout; output is a proposal input for a person to review, never applied (ADR-022).
// Dependencies: standard library and internal/sched/replay.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/replay"
)

func open(p string) (*os.File, error) { return os.Open(p) }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "search":
			return runSearch(args[1:], out, errw)
		case "costmodel":
			return runCost(args[1:], out, errw)
		case "evict":
			return runEvict(args[1:], out, errw)
		}
	}
	fs := flag.NewFlagSet("sched-replay", flag.ContinueOnError)
	fs.SetOutput(errw)
	tracePath := fs.String("trace", "", "JSONL trace (at_ms, prompt_tokens, out_tokens, tenant, model)")
	weightsPath := fs.String("weights", "", "weights JSON (affinity, headroom, queue, speed, health, latency)")
	fleetPath := fs.String("fleet", "", "optional fleet JSON; default is a small built-in fleet")
	baseline := fs.Bool("baseline", false, "also replay today's hand-set weights for comparison")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tracePath == "" || *weightsPath == "" {
		fmt.Fprintln(errw, "usage: sched-replay --trace FILE --weights FILE [--fleet FILE] [--baseline] [--json]")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(errw, "sched-replay:", err); return 1 }
	tf, err := open(*tracePath)
	if err != nil {
		return fail(err)
	}
	defer tf.Close()
	trace, err := replay.ParseTrace(tf)
	if err != nil {
		return fail(err)
	}
	wf, err := open(*weightsPath)
	if err != nil {
		return fail(err)
	}
	defer wf.Close()
	w, err := replay.ParseWeights(wf)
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
	res := map[string]replay.Metrics{}
	m, err := replay.Simulate(trace, fleet, w)
	if err != nil {
		return fail(err)
	}
	res["candidate"] = m
	if *baseline {
		b, err := replay.Simulate(trace, fleet, replay.DefaultWeights())
		if err != nil {
			return fail(err)
		}
		res["baseline"] = b
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res) // map keys encode sorted: deterministic
		return 0
	}
	for _, k := range []string{"baseline", "candidate"} {
		if r, ok := res[k]; ok {
			fmt.Fprintf(out, "%-9s n=%d latency p50/p95 %.0f/%.0f ms  wait p50/p95 %.0f/%.0f ms  util %.2f  fairness %.3f  reloads %d\n",
				k, r.Requests, r.LatencyP50Ms, r.LatencyP95Ms, r.WaitP50Ms, r.WaitP95Ms, r.Utilisation, r.Fairness, r.Reloads)
		}
	}
	return 0
}
