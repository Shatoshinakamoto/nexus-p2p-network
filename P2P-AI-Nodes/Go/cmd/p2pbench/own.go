package main

// own.go — `p2pbench own` (NBS-46): flags and loop around benchprov.Own, which scores the owner's own model while
// the node is idle and keeps the node's score bundle up to date. With --source it also sends the signed results to
// servers that keep them (NBS-52, hosts.go), each time they change.
//
// Security: opt-in; not as root (main.go, CWE-250); the key comes from an owner-only file and is not printed (CWE-522);
// log lines hold fixed words, the tag and suite names (CWE-532). Dependencies: Go standard library, internal/benchprov.

import (
	"context"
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
	var suites, runnerArgs, pass, urls multi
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
	fs.BoolVar(&o.RunnerOut, "runner-output", false, runnerOutHelp)
	fs.StringVar(&o.Scratch, "scratch", "", "absolute folder for workspaces (deleted after each run)")
	fs.Int64Var(&o.FloorMB, "floor-mb", 20480, "free disk (MiB) that must stay for the system")
	fs.DurationVar(&o.RunTimeout, "run-timeout", 2*time.Hour, "longest time one suite may run")
	fs.StringVar(&o.Records, "records", "", "absolute folder that keeps the newest result record per suite")
	fs.StringVar(&o.Out, "out", "", "absolute path of the bundle file (node config bench_host_cards)")
	fs.DurationVar(&o.Every, "every", 7*24*time.Hour, "score again after this time (1h to 720h)")
	fs.DurationVar(&o.Valid, "valid", 14*24*time.Hour, "life of the signed card (1h to 720h)")
	fs.DurationVar(&o.IdleFor, "idle-for", 10*time.Minute, "how long the node must have been idle first")
	fs.Float64Var(&o.MaxCPUPct, "max-cpu", 30, "CPU use (percent) below which the machine counts as idle")
	fs.Var(&urls, "source", "server that keeps host scores, https://host[:port]: gets the signed results whenever they change (repeatable, at most 16)")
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
	pub := ownSources{log: logger.Printf}
	if pub.all, err = hostSources(urls); err != nil {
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
		if st.Wrote { // also at the first quiet moment after a start: the card is made anew
			logger.Printf("own: bundle updated")
			pub.left, pub.next = pub.all, time.Time{}
		}
		pub.send(ctx, o.Out, time.Now())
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
				if len(pub.left) > 0 {
					return 1
				}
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

// ownSources hands the newest bundle to the servers the owner named. One that refuses it or can't be reached is asked
// again after an hour; the node's own bundle and the scoring don't depend on it.
type ownSources struct {
	all  []*benchprov.HostSource
	left []*benchprov.HostSource // did not take the newest bundle yet
	next time.Time               // not asked again before this time
	log  func(string, ...any)
}

func (s *ownSources) send(ctx context.Context, bundle string, now time.Time) {
	if len(s.left) == 0 || now.Before(s.next) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	s.next = now.Add(time.Hour)
	reps, _, err := benchprov.HostPush(ctx, s.left, []string{bundle})
	if err != nil {
		s.log("own: scores not sent: %v", err)
		return
	}
	var left []*benchprov.HostSource
	for i, r := range reps {
		if len(r.Refused) == 0 {
			s.log("own: scores sent to %s", r.Source)
			continue
		}
		left = append(left, s.left[i])
		for why := range r.Refused { // fixed words (benchprov/hosts.go)
			s.log("own: %s did not take the scores: %s", r.Source, why)
		}
	}
	s.left = left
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
