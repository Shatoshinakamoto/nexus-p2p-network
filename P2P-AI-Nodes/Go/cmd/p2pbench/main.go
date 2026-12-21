// Command p2pbench is the opt-in benchmark provider (NBS-17; docs/commands/p2pbench.md). It claims the oldest
// benchmark shard this host can run from a gateway's queue (GATEWAY_BENCH), runs the operator's runner in a
// workspace that is deleted afterwards, and submits the result.
//
//	p2pbench run   --gateway URL --key-file FILE --scratch DIR --runner /abs/prog [--runner-arg A]... [flags]
//	p2pbench once  (same flags): at most one shard, then exit (0 = submitted or idle, 1 = failed)
//	p2pbench check (same flags): validate the settings and print the measured caps, no network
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
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

const version = "0.1.0"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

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
		fmt.Fprintln(stderr, "usage: p2pbench run|once|check|version [flags]")
		return 2
	}
	cmd := args[0]
	if cmd == "version" {
		fmt.Fprintln(stdout, "p2pbench", version)
		return 0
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
	timeout := fs.Duration("run-timeout", 2*time.Hour, "longest time one shard may run")
	beat := fs.Duration("heartbeat", time.Minute, "time between lease heartbeats (keep below the gateway's lease)")
	upload := fs.Bool("upload", false, "also upload result.json (at most 1 MiB) for the job's owner")
	keep := fs.String("keep-dir", "", "opt-in: keep a copy of each result.json here (default: keep nothing)")
	advKey := fs.String("advert-key", "", "owner-only Ed25519 PKCS#8 file (nexus-bench bench-ed25519.pk8): sign capability adverts with the result-signing key")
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
		RunTimeout: *timeout, Heartbeat: *beat, Upload: *upload, KeepDir: *keep, FreeRAM: node.AvailableRAM,
		Log: logger.Printf}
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cmd == "once" {
		out := c.RunOnce(ctx)
		if out.Err != nil {
			logger.Printf("bench: %v", out.Err)
			return 1
		}
		return 0
	}
	// Idle backoff 15 s .. 5 min: a provider must ask for work, but asks less often while the queue is empty.
	wait := 15 * time.Second
	for ctx.Err() == nil {
		out := c.RunOnce(ctx)
		switch {
		case out.Err != nil:
			logger.Printf("bench: %v", out.Err)
			wait = min(wait*2, 5*time.Minute)
		case out.Idle:
			wait = min(wait*2, 5*time.Minute)
		default:
			wait = 15 * time.Second
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	return 0
}
