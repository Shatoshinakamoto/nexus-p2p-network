package main

// way.go -- `--relays-file`, `--relays-key` and `--allow-private-relay`: the way between two machines over the relays of a signed
// relay list, for --view-op, --ci-op, --teleport-op, --host-op and --box-op (docs/features/fleet-way.md). Without them a person starts
// `p2preach serve` and `p2preach forward` by hand and names the forward's address (--view-peer and so on), as before.
//
// Inputs / trust boundaries: arguments come from the person; the relay list is judged by internal/reach. Outputs: outbound
// connections to the relays of the list, lines on stderr.
//
// Security: nothing goes to a relay unless the person names the list and its publisher's key (CWE-1188, CWE-347); who may
// connect is decided by the fleet log, as with a hand-made forward (CWE-863).
//
// Dependencies: Go standard library; internal/fleetway, internal/reach.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetway"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// wayFlags are the arguments of the way over the relays.
type wayFlags struct {
	file, key string
	private   bool
}

func (w *wayFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&w.file, "relays-file", "", "with --view-op, --ci-op, --teleport-op, --host-op or --box-op: signed relay list (relays.json); the way to the other machine is then opened over its relays, and --*-listen and --*-peer are not needed")
	fs.StringVar(&w.key, "relays-key", "", "with --relays-file: the public key (base64) of the publisher whose list counts")
	fs.BoolVar(&w.private, "allow-private-relay", false, "with --relays-file: relays on private or loopback addresses are allowed (LAN, tests)")
}

func (w wayFlags) on() bool { return w.file != "" }

// check is called by every command that can use the way. uses says whether this action reaches or offers something.
func (w wayFlags) check(uses bool) error {
	switch {
	case w == wayFlags{}:
		return nil
	case w.file == "" || w.key == "":
		return errors.New("--relays-file and --relays-key go together")
	case !uses:
		return errors.New("this action uses no other machine, so it takes no --relays-file")
	}
	return nil
}

// needs is the list of needed arguments without the ones that the way makes unnecessary.
func (w wayFlags) needs(names string) []string {
	return slices.DeleteFunc(strings.Fields(names), func(n string) bool { return w.on() && (n == "listen" || n == "peer") })
}

// listen opens the loopback port of a service. With the way over the relays any free port will do.
func (w wayFlags) listen(addr string) (net.Listener, error) {
	if addr == "" && w.on() {
		addr = "127.0.0.1:0"
	}
	return reach.ListenLoopback(addr)
}

func (w wayFlags) book() (*reach.RelayBook, error) {
	b, err := fleetway.Book(w.file, w.key, w.private, nil)
	if err != nil {
		return nil, fmt.Errorf("--relays-file cannot be used: %s", strings.TrimPrefix(err.Error(), "reach: "))
	}
	return b, nil
}

// dialer returns how to connect to a service of the device to: through the address of a hand-made forward when there is one,
// else over the relays.
//
// Security: CWE-668 / CWE-918; an address is a literal loopback address only, as for every other end of a forward.
func (w wayFlags) dialer(id *node.Identity, to, service, peer, peerFlag string) (func(context.Context) (net.Conn, error), error) {
	if peer == "" && w.on() {
		book, err := w.book()
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) (net.Conn, error) { return fleetway.Dial(ctx, book, id.Priv, to, service) }, nil
	}
	ap, err := netip.ParseAddrPort(peer)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, errors.New(peerFlag + " must be a loopback address such as 127.0.0.1:7950, the --listen address of p2preach forward")
	}
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", ap.String())
		if err != nil {
			return nil, errors.New("nothing answers at " + ap.String() + ": is p2preach forward running there?")
		}
		return conn, nil
	}, nil
}

// offer opens the way to the service that listens on ln, when the person asked for it. The returned function ends it.
func (w wayFlags) offer(ctx context.Context, id *node.Identity, k *fleet.Keeper, logPath, service string, ln net.Listener, stderr io.Writer) (func(), error) {
	if !w.on() {
		return func() {}, nil
	}
	book, err := w.book()
	if err != nil {
		return nil, err
	}
	line := func(s string) { fmt.Fprintln(stderr, time.Now().UTC().Format(time.RFC3339), s) }
	way := &fleetway.Way{Service: service, Addr: ln.Addr().String(), Key: id.Priv, Fleet: k, File: logPath + ".way", Book: book, Now: time.Now,
		Say: line, Logf: func(f string, a ...any) { line(fmt.Sprintf(f, a...)) }}
	run, err := way.Offer()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	return func() { cancel(); <-done }, nil
}
