// `p2pbench swarm-publish` and `p2pbench swarm-work` (NBS-36).
//
// `p2pbench swarm-publish`: hand signed result records to the benchmark peer network through a nexus-runtime on
// this machine (NBS-36 first part; internal/benchprov/swarm.go holds the rules and the security notes).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

// swarmPublishCmd parses the flags and prints one line with the counts.
//
// Exit codes: 0 done (even when some files were skipped), 1 the runtime could not be used, 2 bad flags.
// SECURITY: the token is read from an owner-only file and never printed (CWE-522, CWE-532).
func swarmPublishCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench swarm-publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rt := fs.String("runtime", "http://127.0.0.1:11436", "address of the nexus-runtime on this machine (loopback only)")
	tok := fs.String("token-file", "", "owner-only file with the runtime's management token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tok == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: p2pbench swarm-publish --token-file FILE [--runtime URL] RECORD.json|FOLDER ...")
		return 2
	}
	if !benchnet.LoopbackOK(*rt) {
		fmt.Fprintln(stderr, "p2pbench: --runtime must be http(s)://127.0.0.1:<port>")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := benchprov.SwarmPublish(ctx, *rt, *tok, fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "p2pbench: %v (sent %d before that)\n", err, rep.Sent)
		return 1
	}
	fmt.Fprintf(stdout, "{\"sent\":%d,\"skipped\":%d}\n", rep.Sent, rep.Skipped)
	return 0
}

// swarmWorkCmd is `p2pbench swarm-work`: take benchmark jobs straight from the benchmark peer network (through the
// nexus-runtime on this machine), with no gateway. internal/benchprov/swarmwork.go holds the rules.
//
// It prints one JSON report line per pass that saw jobs or published runs. Exit codes: 0 done or stopped, 1 the pass
// could not be done (with --once), 2 bad flags.
// SECURITY: refuses root (in run()); the token and the key come from owner-only files and are never printed
// (CWE-522, CWE-532); the admitted list is required, so a stranger's key can never win a job here (CWE-345); the
// runner is started without a shell (CWE-78).
func swarmWorkCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench swarm-work", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var suites, packs, runnerArgs, pass, admitted multi
	w := &benchprov.SwarmWork{Packs: map[string]string{}}
	fs.StringVar(&w.Runtime, "runtime", "http://127.0.0.1:11436", "address of the nexus-runtime on this machine (loopback only)")
	fs.StringVar(&w.TokenFile, "token-file", "", "owner-only file with the runtime's management token")
	fs.StringVar(&w.ModelFile, "model-file", "", "absolute path of the weights file this provider benchmarks")
	fs.Var(&suites, "suite", "benchmark this provider runs, for example gsm8k (repeatable, at most 32)")
	fs.Var(&packs, "pack", "suite=CID: run jobs for this suite only when they name this test pack (repeatable; default: any pack)")
	keyFile := fs.String("key", "", "owner-only Ed25519 PKCS#8 file (bench-ed25519.pk8); the runner must sign results with the same key")
	fs.Var(&admitted, "admitted", "public key (64 lowercase hex) of a provider whose runs, checks and claims count (repeatable); this provider's own key is added")
	admittedFile := fs.String("admitted-file", "", "file with one admitted public key per line (# starts a comment)")
	fs.IntVar(&w.Witnesses, "witnesses", 1, "admitted providers that must have seen a job before it counts as queued (1 to 64)")
	fs.IntVar(&w.MaxStrikes, "max-strikes", 3, "leave an admitted provider out after others contradicted this many of its runs (0: never, at most 1000)")
	reuse := fs.Int("reuse-days", 30, "a score of the same test at most this many days older than a job answers it (0 to 90)")
	runner := fs.String("runner", "", "absolute path of the benchmark runner program")
	fs.Var(&runnerArgs, "runner-arg", "argument for the runner (repeatable, no shell)")
	fs.Var(&pass, "pass-env", "environment variable passed through to the runner (repeatable)")
	fs.BoolVar(&w.RunnerOut, "runner-output", false, runnerOutHelp)
	fs.StringVar(&w.Scratch, "scratch", "", "absolute folder for workspaces (deleted after each run)")
	fs.Int64Var(&w.FloorMB, "floor-mb", 20480, "free disk (MiB) that must stay for the system")
	fs.Int64Var(&w.RAMMB, "ram-mb", 0, "memory (MiB) offered to a job; jobs that need more are skipped (0: no limit)")
	fs.DurationVar(&w.RunTimeout, "run-timeout", 50*time.Minute, "longest time one job may run (inside the claim)")
	fs.DurationVar(&w.ClaimFor, "claim-for", time.Hour, "life of a claim (1m to 1h)")
	fs.DurationVar(&w.Settle, "settle", 2*time.Minute, "wait after claiming, so other providers' claims can arrive")
	fs.IntVar(&w.MaxJobs, "max-jobs", 1, "jobs run per pass (1 to 16)")
	every := fs.Duration("every", time.Minute, "pause between passes (10s to 1h)")
	once := fs.Bool("once", false, "make one pass, then exit")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	if *every < 10*time.Second || *every > time.Hour {
		return fail(errors.New("--every must be 10s to 1h"))
	}
	key, err := readAdvertKey(*keyFile)
	if err != nil {
		return fail(err)
	}
	if *reuse < 0 || *reuse > 90 { // before the multiplication, which a huge number would overflow (CWE-190)
		return fail(errors.New("--reuse-days must be 0 to 90"))
	}
	for _, v := range packs {
		suite, cid, ok := strings.Cut(v, "=")
		if _, twice := w.Packs[suite]; !ok || twice {
			return fail(errors.New("--pack must be suite=CID, once for each suite")) // Check() looks at both parts
		}
		w.Packs[suite] = cid
	}
	w.Reuse = time.Duration(*reuse) * 24 * time.Hour
	w.Key = key
	own := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	keys := map[string]bool{own: true}
	if *admittedFile != "" {
		// SECURITY: bounded read; every line is checked by Check() below (64 lowercase hex), so a damaged file
		// stops the command instead of narrowing or widening the list silently (CWE-20).
		raw, err := os.ReadFile(*admittedFile)
		if err != nil || len(raw) > 128<<10 {
			return fail(errors.New("--admitted-file could not be read (at most 128 KiB)"))
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				admitted = append(admitted, line)
			}
		}
	}
	w.Admitted = []string{own}
	for _, k := range admitted {
		if !keys[k] {
			keys[k] = true
			w.Admitted = append(w.Admitted, k)
		}
	}
	w.Suites, w.PassEnv, w.Runner = suites, pass, append([]string{*runner}, runnerArgs...)
	logger := log.New(stderr, "", log.LstdFlags)
	w.Log = logger.Printf
	if err := w.Check(); err != nil {
		return fail(err)
	}
	lend, err := lendlimits.Open(logger.Printf)
	if err != nil {
		return fail(err)
	}
	(&benchprov.Config{ScratchRoot: w.Scratch}).SweepStale()
	ctx, stop := benchprov.SignalContext()
	defer stop()
	last := ""
	for ctx.Err() == nil {
		var rep benchprov.SwarmWorkReport
		var err error
		if why := lend.Refuse(lendlimits.Compute); why != "" {
			err = errors.New("this computer does not lend now: " + why) // its owner's limits file (DSV-72)
		} else {
			rep, err = w.Pass(ctx)
		}
		// Runs of an earlier pass can be published before this one fails; they are reported too.
		if len(rep.Runs) > 0 || (err == nil && (rep.Jobs > 0 || *once)) {
			_ = json.NewEncoder(stdout).Encode(rep)
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			logger.Printf("swarm-work: %s", msg) // once per change, so a stopped runtime doesn't fill the log (CWE-779)
		}
		last = msg
		if *once {
			if err != nil {
				return 1
			}
			return 0
		}
		select {
		case <-ctx.Done():
		case <-time.After(*every):
		}
	}
	return 0
}
