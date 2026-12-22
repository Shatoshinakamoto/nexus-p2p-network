package main

// own.go — `p2pbench own` (NBS-46): flags and loop around benchprov.Own, which scores the owner's own model while
// the node is idle and keeps the node's score bundle up to date.
//
// Security: opt-in; not as root (main.go, CWE-250); the key comes from an owner-only file and is not printed (CWE-522);
// log lines hold fixed words, the tag and suite names (CWE-532). Dependencies: Go standard library, internal/benchprov.

import (
	"flag"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
)

// ownCmd runs own; exit codes: 0 done or stopped, 1 a --once run failed, 2 bad settings.
func ownCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench own", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var suites, runnerArgs, pass multi
	o := &benchprov.Own{}
	fs.StringVar(&o.Model, "model", "", "model tag as the node serves it")
	fs.StringVar(&o.ModelFile, "model-file", "", "absolute path of the weights file behind the tag")
	fs.Var(&suites, "suite", "benchmark to score, for example gsm8k (repeatable, at most 8)")
	fs.StringVar(&o.Tier, "tier", "quick", "quick, standard or full (passed to the runner)")
	keyFile := fs.String("key", "", "owner-only Ed25519 PKCS#8 file the runner signs results with (bench-ed25519.pk8)")
	fs.StringVar(&o.NodeStatus, "node-status", "http://127.0.0.1:8081", "the node's status address (its status_listen)")
	runner := fs.String("runner", "", "absolute path of the benchmark runner program")
	fs.Var(&runnerArgs, "runner-arg", "argument for the runner (repeatable, no shell)")
	fs.Var(&pass, "pass-env", "environment variable passed through to the runner (repeatable)")
	fs.StringVar(&o.Scratch, "scratch", "", "absolute folder for workspaces (deleted after each run)")
	fs.Int64Var(&o.FloorMB, "floor-mb", 20480, "free disk (MiB) that must stay for the system")
	fs.DurationVar(&o.RunTimeout, "run-timeout", 2*time.Hour, "longest time one suite may run")
	fs.StringVar(&o.Records, "records", "", "absolute folder that keeps the newest result record per suite")
	fs.StringVar(&o.Out, "out", "", "absolute path of the bundle file (node config bench_host_cards)")
	fs.DurationVar(&o.Every, "every", 7*24*time.Hour, "score again after this time (1h to 720h)")
	fs.DurationVar(&o.Valid, "valid", 14*24*time.Hour, "life of the signed card (1h to 720h)")
	fs.DurationVar(&o.IdleFor, "idle-for", 10*time.Minute, "how long the node must have been idle first")
	fs.Float64Var(&o.MaxCPUPct, "max-cpu", 30, "CPU use (percent) below which the machine counts as idle")
	once := fs.Bool("once", false, "score everything that is due now, then exit")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	o.Suites, o.PassEnv, o.Runner = suites, pass, append([]string{*runner}, runnerArgs...)
	key, err := readAdvertKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	o.Key = key
	logger := log.New(stderr, "", log.LstdFlags)
	o.Log = logger.Printf
	if err := o.Check(); err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	(&benchprov.Config{ScratchRoot: o.Scratch}).SweepStale()
	ctx, stop := benchprov.SignalContext()
	defer stop()
	last := ""
	for ctx.Err() == nil {
		st := o.Step(ctx)
		if st.Scored != "" {
			logger.Printf("own: %s scored with %s", o.Model, st.Scored)
		}
		if st.Wrote {
			logger.Printf("own: bundle updated")
		}
		msg := ""
		if st.Err != nil {
			msg = st.Err.Error()
		}
		if msg != "" && msg != last {
			logger.Printf("own: %s", msg) // once per change, so a stopped node doesn't fill the log (CWE-779)
		}
		last = msg
		if *once {
			switch {
			case st.Err != nil:
				return 1
			case st.Wait == "" && st.Scored == "": // nothing is due any more
				return 0
			case st.Scored != "":
				continue
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(ownPause(st, o.IdleFor)):
		}
	}
	return 0
}

// ownPause is the time to the next look: soon after a score (another suite may be due), no longer than the asked idle
// time while the node settles, else once a minute.
func ownPause(st benchprov.OwnStep, idleFor time.Duration) time.Duration {
	switch {
	case st.Scored != "":
		return time.Second
	case st.Wait == "settling":
		return min(max(idleFor, time.Second), time.Minute)
	}
	return time.Minute
}
