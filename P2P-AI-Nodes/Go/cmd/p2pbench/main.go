// Command p2pbench is the opt-in benchmark provider (NBS-17; docs/commands/p2pbench.md). It claims the oldest
// benchmark shard this host can run from a gateway's queue (GATEWAY_BENCH), runs the operator's runner in a
// workspace that is deleted afterwards, and submits the result.
//
//	p2pbench run   --gateway URL --key-file FILE --scratch DIR --runner /abs/prog [--runner-arg A]... [flags]
//	p2pbench once  (same flags): at most one shard, then exit (0 = submitted or idle, 1 = failed)
//	p2pbench check (same flags): validate the settings and print the measured caps, no network
//	p2pbench vault-key  --out FILE: new X25519 vault key (owner-only); prints the public key for the master (NBS-19)
//	p2pbench vault-open --key FILE --envelope FILE --pack ID --job ID --out FILE: opens sealed items released to
//	                    this provider for one job (written owner-only; the runner deletes the workspace afterwards)
//	p2pbench host-card --model TAG --node-id ID --key FILE --result FILE... --out FILE: signs this owner's own
//	                    results into the bundle a node sends to its gateway (host.go, NBS-45)
//	p2pbench own  --model TAG --model-file FILE --suite NAME... --key FILE ...: scores this owner's own model while the
//	                    node is idle and keeps that bundle up to date (own.go, NBS-46)
//	p2pbench hosts push|pull|keys --source URL...: sends such results to servers that keep them, or fetches what
//	                    they know about a model; every record is verified here (hosts.go, NBS-52)
//	p2pbench version
//
// Exit codes: 0 success; 1 runtime failure; 2 invalid arguments or config, or running as root.
//
// Security: never runs as root (CWE-250); the API key comes from an owner-only file and is never logged or passed to
// the runner (CWE-522, CWE-532, CWE-526); https only (http to loopback); workspaces removed after every job and swept
// at start (owner rule 2026-12-21: providers keep nothing). Dependencies: Go standard library, internal/benchprov,
// internal/node (available RAM).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

const version = "0.4.0"

const runnerOutHelp = "also log what the runner prints, to find out why a run fails (it can contain test questions and answers)"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// stdin is what --stop-with-stdin watches; tests put a pipe here.
var stdin io.Reader = os.Stdin

// untilClosed returns a context that also ends when r ends. A program that starts p2pbench with a pipe as standard input
// can so stop it on every system without a signal, and p2pbench does not outlive that program: the system closes the pipe
// then (CWE-404). What is written to r is thrown away.
func untilClosed(ctx context.Context, r io.Reader) (context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(ctx)
	go func() {
		_, _ = io.Copy(io.Discard, r)
		stop()
	}()
	return ctx, stop
}

// readKey reads the API key from an owner-only regular file (CWE-522, CWE-732).
func readKey(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("key file must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New("key file must not be readable by group or others (chmod 600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read the key file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return "", errors.New("cannot read the key file")
	}
	return strings.TrimSpace(string(b)), nil
}

// readAdvertKey reads the provider's result-signing Ed25519 key (PKCS#8, DER as nexus-bench writes
// bench-ed25519.pk8, or PEM) from an owner-only file (CWE-522, CWE-732). NBS-16 signed capability adverts.
func readAdvertKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("advert key file must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("advert key file must not be readable by group or others (chmod 600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read the advert key file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, errors.New("cannot read the advert key file")
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		raw = blk.Bytes
	}
	k, err := x509.ParsePKCS8PrivateKey(raw)
	ek, isEd := k.(ed25519.PrivateKey)
	if err != nil || !isEd {
		return nil, errors.New("advert key must be an Ed25519 PKCS#8 key (nexus-bench bench-ed25519.pk8)")
	}
	return ek, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: p2pbench run|once|check|own|host-card|hosts|swarm-publish|swarm-work|vault-key|vault-open|version [flags]")
		return 2
	}
	cmd := args[0]
	if cmd == "version" {
		fmt.Fprintln(stdout, "p2pbench", version)
		return 0
	}
	if cmd == "vault-key" || cmd == "vault-open" || cmd == "host-card" || cmd == "hosts" || cmd == "own" || cmd == "swarm-publish" || cmd == "swarm-work" {
		if os.Geteuid() == 0 {
			fmt.Fprintln(stderr, "p2pbench: refusing to run as root") // SECURITY: CWE-250
			return 2
		}
		if cmd == "host-card" {
			return hostCardCmd(args[1:], stdout, stderr)
		}
		if cmd == "hosts" {
			return hostsCmd(args[1:], stdout, stderr)
		}
		if cmd == "own" {
			return ownCmd(args[1:], stdout, stderr)
		}
		if cmd == "swarm-publish" {
			return swarmPublishCmd(args[1:], stdout, stderr)
		}
		if cmd == "swarm-work" {
			return swarmWorkCmd(args[1:], stdout, stderr)
		}
		return vaultCmd(cmd, args[1:], stdout, stderr)
	}
	if cmd != "run" && cmd != "once" && cmd != "check" {
		fmt.Fprintln(stderr, "unknown command", cmd)
		return 2
	}
	// SECURITY: a benchmark needs no privilege; refuse root (CWE-250). Geteuid is -1 on Windows.
	if os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "p2pbench: refusing to run as root")
		return 2
	}
	fs := flag.NewFlagSet("p2pbench "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var runnerArgs, mods, pass multi
	gw := fs.String("gateway", "", "gateway base URL (https://host[:port]; http only to loopback)")
	keyFile := fs.String("key-file", "", "owner-only file holding this provider's gateway API key")
	scratch := fs.String("scratch", "", "absolute folder for per-job workspaces (deleted after each job)")
	floor := fs.Int64("floor-mb", 20480, "free disk (MiB) always kept for the system, never offered to jobs")
	ram := fs.Int64("ram-mb", 0, "RAM (MiB) offered to jobs; 0 = measure available RAM")
	vram := fs.Int64("vram-mb", 0, "free VRAM (MiB) offered to jobs; 0 = none")
	runner := fs.String("runner", "", "absolute path of the benchmark runner program")
	fs.Var(&runnerArgs, "runner-arg", "argument for the runner (repeatable, no shell)")
	fs.Var(&mods, "modality", "modality this host benchmarks: text|vision|image|video|audio|retrieval|omni (repeatable)")
	fs.Var(&pass, "pass-env", "environment variable passed through to the runner (repeatable)")
	runnerOut := fs.Bool("runner-output", false, runnerOutHelp)
	timeout := fs.Duration("run-timeout", 2*time.Hour, "longest time one shard may run")
	beat := fs.Duration("heartbeat", time.Minute, "time between lease heartbeats (keep below the gateway's lease)")
	upload := fs.Bool("upload", false, "also upload result.json (at most 1 MiB) for the job's owner")
	keep := fs.String("keep-dir", "", "opt-in: keep a copy of each result.json here (default: keep nothing)")
	advKey := fs.String("advert-key", "", "owner-only Ed25519 PKCS#8 file (nexus-bench bench-ed25519.pk8): sign capability adverts with the result-signing key")
	hf := fs.Bool("hf", true, "take Hugging Face jobs: download the pinned model from huggingface.co, delete it afterwards (false = refuse them)")
	caFile := fs.String("ca-file", "", "PEM file with the CA that signed the gateway's certificate (default: the system's CAs)")
	pins := fs.String("pin-sha256", "", "SHA-256 of the gateway's certificate, up to 4 separated by commas; any other certificate is refused")
	withStdin := fs.Bool("stop-with-stdin", false, "stop as on Ctrl+C when standard input is closed (for a program that starts p2pbench)")
	low := fs.Bool("low-priority", false, "run the runner after the computer's other programs")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	key := ""
	if cmd != "check" || *keyFile != "" {
		k, err := readKey(*keyFile)
		if err != nil {
			fmt.Fprintln(stderr, "p2pbench:", err)
			return 2
		}
		key = k
	}
	if cmd == "check" && key == "" {
		key = "check-only"
	}
	if len(mods) == 0 {
		mods = multi{"text"}
	}
	logger := log.New(stderr, "", log.LstdFlags)
	c := &benchprov.Config{Gateway: *gw, APIKey: key, ScratchRoot: *scratch, FloorMB: *floor, RAMMB: *ram,
		VRAMMB: *vram, Modalities: mods, Runner: append([]string{*runner}, runnerArgs...), PassEnv: pass,
		RunTimeout: *timeout, Heartbeat: *beat, Upload: *upload, KeepDir: *keep, NoHF: !*hf, FreeRAM: node.AvailableRAM,
		RunnerOutput: *runnerOut, LowPriority: *low, Log: logger.Printf}
	if *caFile != "" || *pins != "" {
		// The node's own rules for a gateway with a private CA or a pinned certificate (join files carry both).
		hc, err := node.GatewayHTTPClient(*gw, node.TLSConfig{CAFile: *caFile, PinSHA256: *pins}, time.Minute)
		if err != nil {
			fmt.Fprintln(stderr, "p2pbench: --ca-file or --pin-sha256:", err)
			return 2
		}
		c.HTTP = hc
	}
	if *advKey != "" {
		ak, err := readAdvertKey(*advKey)
		if err != nil {
			fmt.Fprintln(stderr, "p2pbench:", err)
			return 2
		}
		c.AdvertKey = ak
	}
	if err := c.Check(); err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	if cmd == "check" {
		fmt.Fprintf(stdout, "ok: scratch %s, modalities %s\n", *scratch, strings.Join(mods, ","))
		return 0
	}
	if n := c.SweepStale(); n > 0 {
		logger.Printf("bench: removed %d workspace(s) left by an earlier crash", n)
	}
	lend, err := lendlimits.Open(logger.Printf)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	c.Lend = lend
	ctx, stop := benchprov.SignalContext()
	defer stop()
	if *withStdin {
		ctx, stop = untilClosed(ctx, stdin)
		defer stop()
	}
	if cmd == "once" {
		out := c.RunOnce(ctx)
		if out.Err != nil {
			logger.Printf("bench: %v", out.Err)
			return 1
		}
		return 0
	}
	work(ctx, c.RunOnce, logger.Printf)
	return 0
}

// work runs shard after shard until ctx ends. The pauses grow from 15 s to 5 min: a provider must ask for work, but asks
// less often while there is none.
func work(ctx context.Context, once func(context.Context) benchprov.Outcome, logf func(string, ...any)) {
	wait, waiting := 15*time.Second, false
	for ctx.Err() == nil {
		out := once(ctx)
		switch {
		case out.Err != nil:
			logf("bench: %v", out.Err)
			wait, waiting = min(wait*2, 5*time.Minute), false
		case out.Idle:
			if !waiting { // said once, so that a person sees that the gateway answers
				logf("bench: connected; the gateway has no work for this computer now")
			}
			wait, waiting = min(wait*2, 5*time.Minute), true
		default:
			wait, waiting = 15*time.Second, false
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

// vaultCmd runs vault-key and vault-open (NBS-19). Errors are fixed words; item text and keys are never printed
// (CWE-532).
func vaultCmd(cmd string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "output file (created new, owner-only)")
	key := fs.String("key", "", "owner-only X25519 vault key file (vault-open)")
	env := fs.String("envelope", "", "envelope JSON from the master's release (vault-open)")
	pack := fs.String("pack", "", "expected pack id, 64 hex (vault-open)")
	job := fs.String("job", "", "expected job id (vault-open)")
	if fs.Parse(args) != nil || *out == "" || fs.NArg() != 0 {
		return 2
	}
	if cmd == "vault-key" {
		pub, err := benchprov.NewVaultKey(*out)
		if err != nil {
			fmt.Fprintln(stderr, "p2pbench:", err)
			return 1
		}
		fmt.Fprintf(stdout, "{\"vault_public_key\":%q}\n", pub)
		return 0
	}
	if *key == "" || *env == "" || *pack == "" || *job == "" {
		return 2
	}
	k, err := benchprov.ReadVaultKey(*key)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 1
	}
	st, err := os.Lstat(*env)
	if err != nil || !st.Mode().IsRegular() || st.Size() > benchprov.MaxEnvelope {
		fmt.Fprintln(stderr, "p2pbench: bad_envelope") // SECURITY: regular file, capped (CWE-59, CWE-400)
		return 1
	}
	raw, err := os.ReadFile(*env)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench: bad_envelope")
		return 1
	}
	plain, err := benchprov.OpenVaultEnvelope(raw, k, *pack, *job)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 1
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: new, owner-only (CWE-732)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench: out_exists_or_unwritable")
		return 1
	}
	defer f.Close()
	if _, err := f.Write(plain); err != nil {
		fmt.Fprintln(stderr, "p2pbench: write_failed")
		return 1
	}
	fmt.Fprintf(stdout, "{\"ok\":true,\"bytes\":%d}\n", len(plain))
	return 0
}
