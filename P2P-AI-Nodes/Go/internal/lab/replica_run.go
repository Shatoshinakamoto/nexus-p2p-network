package lab

// replica_run.go -- starts the recorded-capture replica inside a lab run so dynamic catalogue tools have a target
// (B5 part 2 of the tool-integrations plan, 2026-12-12; docs/features/recorded-capture-replica.md).
//
// What: the first HAR recording among the lab's inputs is loaded with labreplica.Load and served by
// labreplica.Replica on 127.0.0.1 on a free port, in this process, for the length of the scan. Dynamic tools get
// its address through the {url} placeholder; it is stopped before the report is written.
//
// Trust boundaries and security controls: the capture is untrusted and goes through the hardened loader (size,
// entry and body caps; one origin; no request credentials; Set-Cookie values redacted; CWE-400, CWE-522). The
// listener accepts only a loopback address (labreplica.Listen refuses anything else, NIST SC-7), and the lab
// itself has no network, so nothing outside the lab can reach it or be reached. The replica answers only what was
// recorded; it runs no code from the capture. Server timeouts and header caps are labreplica's (CWE-400).
//
// Dependencies: Go standard library and internal/labreplica.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labreplica"
)

// runningReplica is a replica serving one capture on loopback.
type runningReplica struct {
	file   string // the capture's path
	url    string // http://127.0.0.1:<port>/
	cancel context.CancelFunc
	done   chan struct{}
}

// firstCapture is the capture a lab replays: the first by name, so the choice is deterministic.
func firstCapture(captures []string) string {
	s := append([]string(nil), captures...)
	sort.Strings(s)
	return s[0]
}

// startReplica loads path and serves it on 127.0.0.1:0. The caller must call stop.
func startReplica(path string) (*runningReplica, error) {
	c, err := loadCapture(path)
	if err != nil {
		return nil, err
	}
	// SECURITY: loopback only; Listen refuses any other address (NIST SC-7).
	ln, err := labreplica.Listen("127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not listen on loopback")
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	r := &runningReplica{file: path, url: fmt.Sprintf("http://127.0.0.1:%d/", port), cancel: cancel, done: make(chan struct{})}
	rep := labreplica.New(c)
	go func() {
		defer close(r.done)
		_ = rep.Serve(ctx, ln)
	}()
	return r, nil
}

// stop shuts the replica down and waits for it.
func (r *runningReplica) stop() {
	r.cancel()
	<-r.done
}
