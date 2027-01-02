package fleetci

// boxnet.go -- borrowing a box on another machine of the fleet (SHP-N8): the lender's server and the borrower's client.
//
// Purpose: Serve answers claim, run, release and list on a loopback port that other machines of the fleet reach through a
// reach port forward or the relays of a relay list, as the CI runner does. BoxClient sends those requests. One connection
// carries one request; the messages are the lines of wire.go inside a TLS session with both device keys.
//
// Inputs / trust boundaries: every connection is untrusted until the other end proved a device key that is a live member of
// the fleet AND is listed in "borrowers". A borrower holds everything the lender answers for untrusted too.
// Outputs: messages, audit lines.
//
// Security controls: CWE-306 / CWE-287 (mutual TLS 1.3 by device key, post-quantum hybrid always, ALPN of its own, CWE-441),
// CWE-863 / CWE-613 (fleet log and borrower list for every connection and every 2 s; a device that is removed loses its
// boxes and its running command), CWE-668 (loopback listener only), CWE-400 / CWE-770 (connections, per device too, size of a
// request, time), CWE-404 (a borrower that goes away ends its command; a lender that stops removes the lent boxes), CWE-117 /
// CWE-150 (fixed words, control characters removed from what a lender sends), NIST AC-3, IA-3, SC-8.
//
// Dependencies: Go standard library; internal/fleet, internal/reach, internal/teleport.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	// BoxALPN is the TLS protocol name of a lender.
	BoxALPN = "nexus-box/1"

	maxBoxRequest = maxBoxStdin*4/3 + 1<<20 // the input in base64 and the arguments
	boxLook       = 2 * time.Second
)

// Serve lends boxes on ln until ctx ends; then it ends the lent boxes and returns. Call Prepare first.
//
// Errors: a listener that is not on a loopback address, a lender that is no member of its fleet, no borrower.
func (x *Boxes) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() { // SECURITY: CWE-668
		return errors.New("boxes are lent on a loopback address only")
	}
	if len(x.Rules.Borrowers) == 0 {
		return errors.New(`"borrowers" of the box rules is empty: nobody may borrow`)
	}
	self := hex.EncodeToString(x.Key.Public().(ed25519.PublicKey))
	if _, _, err := teleport.Members(x.Fleet, x.Now(), self, ""); err != nil {
		return err
	}
	unlock, err := fleet.LockFile(filepath.Join(x.Dir, "lend.lock"), 0)
	if err != nil {
		return errors.New("another program lends from this folder already")
	}
	defer unlock()
	cfg, err := reach.DeviceServerTLS(x.Key, BoxALPN)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	var conns sync.WaitGroup
	conns.Go(func() {
		t := time.NewTicker(boxLook)
		defer t.Stop()
		for {
			x.recall(self, func(owner string) bool { return x.allowed(self, owner) != nil })
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	pending, peers := make(chan struct{}, maxConns), &peerCount{n: map[string]int{}}
	for {
		c, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() == nil {
				err = errors.New("the lender stopped listening")
			}
			break
		}
		select {
		case pending <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		conns.Go(func() {
			defer func() { <-pending }()
			defer c.Close()
			x.serve(ctx, c, cfg, self, peers)
		})
	}
	cancel()
	conns.Wait()
	x.recall(self, func(string) bool { return true }) // nobody watches the lent boxes from now on
	return err
}

// recall ends the lent boxes whose owner gone says so about, and removes what is over.
func (x *Boxes) recall(self string, gone func(owner string) bool) {
	var all []Box
	if x.locked(func() error { all = x.sweep(); return nil }) != nil {
		return
	}
	for _, b := range all {
		if b.Owner != self && b.Owner != "" && gone(b.Owner) && x.end(b.ID) == nil {
			x.audit(b.Owner, "recalled box="+b.ID[:8])
		}
	}
}

// allowed says whether the device may borrow now: a live member, and on the owner's list.
func (x *Boxes) allowed(self, peer string) error {
	if _, _, err := teleport.Members(x.Fleet, x.Now(), self, peer); err != nil {
		return err
	}
	if !x.Rules.Lends(peer) {
		return refuse(RefusedBorrower, "not in \"borrowers\"")
	}
	return nil
}

// serve handles one connection.
func (x *Boxes) serve(ctx context.Context, raw net.Conn, cfg *tls.Config, self string, peers *peerCount) {
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	conn := tls.Server(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		x.audit("", "refused word=no_session")
		return
	}
	pub, _ := reach.PeerKey(conn.ConnectionState()) // DeviceServerTLS let no other session through
	l := &link{c: conn, w: stepConn{conn}, peer: hex.EncodeToString(pub)}
	_ = conn.SetDeadline(time.Time{})
	no := func(err error) {
		word := teleport.Word(err)
		x.audit(l.peer, "refused word="+word)
		if l.say(message{T: "refused", Word: word}) == nil {
			_ = conn.CloseWrite()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(conn, maxBoxRequest))
		}
	}
	// SECURITY: deny by default, before one byte of a request is read.
	if err := x.allowed(self, l.peer); err != nil {
		no(err)
		return
	}
	if !peers.add(l.peer, 1) {
		no(refuse(teleport.RefusedBusy, "too many connections of one device"))
		return
	}
	defer peers.add(l.peer, -1)
	l.br = bufio.NewReaderSize(l.w, maxBoxRequest)
	m, err := readMessage(l.br, maxBoxRequest)
	if err != nil {
		no(err)
		return
	}
	var answer message
	switch m.T {
	case "claim":
		var b Box
		if b, err = x.Claim(l.peer, m.Lease); err == nil {
			answer = message{T: "boxes", Boxes: []Box{b}}
		}
	case "list":
		var all []Box
		if all, err = x.List(l.peer); err == nil {
			answer = message{T: "boxes", Boxes: all}
		}
	case "release":
		if err = x.Release(l.peer, m.Box); err == nil {
			answer = message{T: "done"}
		}
	case "run":
		var r *BoxResult
		if r, err = x.runFor(ctx, l, self, m); err == nil {
			answer = message{T: "ran", Ran: r}
		}
	default:
		err = refuse(teleport.RefusedMalformed, "an unknown request")
	}
	if err != nil {
		no(err)
		return
	}
	if l.say(answer) == nil {
		_ = conn.CloseWrite()
	}
}

// runFor runs a borrower's command while its connection lasts.
func (x *Boxes) runFor(ctx context.Context, l *link, self string, m message) (*BoxResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var watch sync.WaitGroup
	defer watch.Wait()
	done := make(chan struct{})
	defer close(done)
	// The borrower says nothing more: anything it does, closing too, ends the command (CWE-404).
	_ = l.c.SetReadDeadline(time.Time{})
	gone := make(chan struct{})
	go func() { // ends when the connection is closed, after the answer at the latest
		_, _ = l.c.Read(make([]byte, 1))
		close(gone)
	}()
	watch.Go(func() {
		t := time.NewTicker(waitEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-gone:
				cancel()
				return
			case <-t.C:
				if l.say(message{T: "wait"}) != nil {
					cancel()
				}
			}
		}
	})
	return x.Run(ctx, l.peer, m.Box, m.Argv, m.Stdin)
}

// BoxClient borrows from one lender.
type BoxClient struct {
	Key    ed25519.PrivateKey
	Lender string // the lender's device key, 64 hex; pinned
	Dial   func(ctx context.Context) (net.Conn, error)
}

// ask sends one request and returns the answer of the wanted kind.
func (c *BoxClient) ask(ctx context.Context, m message, want string) (message, error) {
	cl := &Client{Key: c.Key, Runner: c.Lender, Dial: c.Dial, alpn: BoxALPN}
	l, done, err := cl.open(ctx, m)
	if err != nil {
		return message{}, err
	}
	defer done()
	stop := context.AfterFunc(ctx, func() { _ = l.c.Close() })
	defer stop()
	a, err := l.next()
	if err == nil && a.T != want {
		err = refuse(teleport.RefusedMalformed, "the other machine answered something else")
	}
	return a, err
}

// boxes asks and holds the answer to its rules: only boxes of this device, well formed.
func (c *BoxClient) boxes(ctx context.Context, m message) ([]Box, error) {
	a, err := c.ask(ctx, m, "boxes")
	self := hex.EncodeToString(c.Key.Public().(ed25519.PublicKey))
	if err == nil && (len(a.Boxes) > 16 || slices.ContainsFunc(a.Boxes, func(b Box) bool { return !b.valid() || b.Owner != self })) {
		err = refuse(teleport.RefusedMalformed, "the other machine sent something that cannot be read")
	}
	return a.Boxes, err
}

// Claim borrows a box for at most leaseS seconds (0: as long as the lender allows).
func (c *BoxClient) Claim(ctx context.Context, leaseS int) (Box, error) {
	all, err := c.boxes(ctx, message{T: "claim", Lease: leaseS})
	if err == nil && len(all) != 1 {
		err = refuse(teleport.RefusedMalformed, "the other machine sent no box")
	}
	if err != nil {
		return Box{}, err
	}
	return all[0], nil
}

// List returns the boxes this device has there.
func (c *BoxClient) List(ctx context.Context) ([]Box, error) {
	return c.boxes(ctx, message{T: "list"})
}

// Release gives a box back.
func (c *BoxClient) Release(ctx context.Context, id string) error {
	_, err := c.ask(ctx, message{T: "release", Box: id}, "done")
	return err
}

// Run runs one command in a borrowed box. When ctx ends, the lender ends the command.
func (c *BoxClient) Run(ctx context.Context, id string, argv []string, stdin []byte) (*BoxResult, error) {
	if len(stdin) > maxBoxStdin {
		return nil, refuse(teleport.RefusedMalformed, "the input is larger than 1 MiB")
	}
	a, err := c.ask(ctx, message{T: "run", Box: id, Argv: argv, Stdin: stdin}, "ran")
	if err != nil {
		return nil, err
	}
	states := []string{StatePassed, StateFailed, StateTimeout, StateOutput, StateDisk, StateProcs, StateCanceled, StateNotStarted}
	if a.Ran == nil || !slices.Contains(states, a.Ran.State) || len(a.Ran.Output) > maxTail || a.Ran.Bytes < 0 {
		return nil, refuse(teleport.RefusedMalformed, "the other machine sent something that cannot be read")
	}
	a.Ran.Output = clean(a.Ran.Output) // SECURITY: CWE-150; it goes to a terminal
	return a.Ran, nil
}
