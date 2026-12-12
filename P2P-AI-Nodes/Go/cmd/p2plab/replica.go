// File: P2P-AI-Nodes/Go/cmd/p2plab/replica.go (B5, 2026-12-12; docs/commands/p2plab.md "replica")
//
// Purpose: `p2plab replica` serves a recorded capture (HAR file) of the person's own web app on loopback inside the
// offline lab, so dynamic lab tools have a target without running the app (internal/labreplica). With --summary it
// prints which endpoints the capture covers and exits.
//
// Inputs / trust boundary: the HAR path (a lab input file, untrusted content) and flags set by the lab runner.
//
// Security controls: the HAR must be a regular file, not a link (CWE-59), and is size-capped before parsing
// (CWE-400); the listen address must be loopback (labreplica.LoopbackAddr, CWE-1327); the server stops after
// --max-wall-s at most (CWE-400); output is JSON written with encoding/json (no capture values beyond the summary's
// endpoint paths and parameter names, CWE-200); errors are fixed messages without file content (CWE-209).
//
// Dependencies: Go standard library and internal/labreplica.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labreplica"
)

// originList is a repeatable --origin flag.
type originList []string

func (o *originList) String() string { return strings.Join(*o, ",") }
func (o *originList) Set(v string) error {
	if len(*o) >= 8 {
		return errors.New("at most 8 --origin values")
	}
	if labreplica.NormaliseHost(v) == "" {
		return errors.New("an origin is host or host:port, for example app.example:8443")
	}
	*o = append(*o, v)
	return nil
}

// runReplica implements `p2plab replica`. It returns the process exit code: 0 done, 1 the capture or the address
// could not be used, 2 bad flags.
func runReplica(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2plab replica", flag.ContinueOnError)
	fs.SetOutput(stderr)
	har := fs.String("har", "", "path of the HAR file (required)")
	addr := fs.String("addr", "127.0.0.1:0", "loopback address to listen on; port 0 picks a free port")
	summary := fs.Bool("summary", false, "print the endpoints the capture covers as JSON and exit")
	maxWall := fs.Int("max-wall-s", 3600, "stop serving after this many seconds (1-86400)")
	maxMB := fs.Int("max-mb", 64, "refuse a HAR file larger than this many MiB (1-256)")
	var origins originList
	fs.Var(&origins, "origin", "host or host:port to replay (repeatable, at most 8); default: the first HTML page's host")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *har == "" || fs.NArg() != 0 || *maxWall < 1 || *maxWall > 86400 || *maxMB < 1 || *maxMB > 256 {
		fmt.Fprintln(stderr, "p2plab replica: --har is required; --max-wall-s is 1-86400 and --max-mb 1-256; no other arguments")
		return 2
	}
	// SECURITY: check the address before reading anything, so a bad call fails fast (CWE-1327).
	if !*summary {
		if _, err := labreplica.LoopbackAddr(*addr); err != nil {
			fmt.Fprintln(stderr, "p2plab replica:", err)
			return 2
		}
	}
	c, err := loadHAR(*har, int64(*maxMB)<<20, origins)
	if err != nil {
		fmt.Fprintln(stderr, "p2plab replica:", err)
		return 1
	}
	rep := labreplica.New(c)
	enc := json.NewEncoder(stdout)
	if *summary {
		if err := enc.Encode(rep.Summary()); err != nil {
			return 1
		}
		return 0
	}
	ln, err := labreplica.Listen(*addr)
	if err != nil {
		fmt.Fprintln(stderr, "p2plab replica: cannot listen on that loopback address")
		return 1
	}
	_ = enc.Encode(map[string]any{"listening": "http://" + ln.Addr().String(), "origins": c.Origins, "entries": len(c.Entries)})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(*maxWall)*time.Second)
	defer cancel()
	if err := rep.Serve(ctx, ln); err != nil {
		fmt.Fprintln(stderr, "p2plab replica: the server stopped with an error")
		return 1
	}
	return 0
}

// loadHAR opens the HAR file (a regular file, not a link) and loads it with the size cap.
func loadHAR(path string, maxBytes int64, origins []string) (*labreplica.Capture, error) {
	// SECURITY: Lstat, so a symlink planted in the workspace cannot point the replica at another file (CWE-59).
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("the HAR path is not a regular file")
	}
	if fi.Size() > maxBytes {
		return nil, labreplica.ErrTooLarge
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the HAR file cannot be opened")
	}
	defer f.Close()
	return labreplica.Load(f, labreplica.Options{MaxBytes: maxBytes, Origins: origins})
}
