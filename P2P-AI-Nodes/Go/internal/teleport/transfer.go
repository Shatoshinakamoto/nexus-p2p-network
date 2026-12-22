package teleport

// transfer.go -- a pack over the network, from one device of the fleet to another.
//
// Purpose: the receiving machine runs an Inbox on a loopback port. The other machine reaches that port through a reach
// port forward (SHP-N15), so nothing new listens on the network. Inside that stream both devices open a TLS session of
// their own, in which each proves its device key; what lies between them (relay, forward, other programs on either
// machine) sees ciphertext and can only cut the connection.
//
//	sender                                    inbox
//	  <-------- mutual TLS 1.3, both device keys, post-quantum hybrid -------->
//	  <- ready {have, max_bytes}              which commits are here, how much may come
//	  pack: head ->                           (a sender that only asks closes here)
//	  <- go | refused {word}                  decided on the signed description alone
//	  pack: bundle and files ->
//	  <- wait ... done {receipt} | refused {word}
//
// Inputs / trust boundaries: on both sides everything the other one sends is untrusted; the sender believes a word only
// from the fixed list and a receipt only with the receiver's signature. Outputs: a workspace (unpack.go) and audit lines
// of fixed words, short ids and counts.
//
// Security controls: CWE-287 / CWE-306 (reach.DeviceServerTLS / DeviceClientTLS), CWE-863 (fleet membership, unpack.go),
// CWE-319 / CWE-757 (TLS 1.3, hybrid key exchange always), CWE-668 (loopback listener only), CWE-400 / CWE-770 (one
// workspace at a time, bounded messages, a time limit on every read and write and on the whole), CWE-117 / CWE-532 /
// CWE-209 (fixed words on the wire and in the audit), NIST AC-3, AU-3, IA-3, SC-8.
//
// Dependencies: Go standard library; internal/reach.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const (
	// ALPN is the TLS protocol name of a workspace transfer.
	ALPN = "nexus-teleport/1"

	maxMessage    = 32 << 10
	handshakeWait = 10 * time.Second
	stepWait      = 60 * time.Second // each read and write has to get somewhere in this time
	waitEvery     = 5 * time.Second
	transferLimit = 2 * time.Hour
	maxPending    = 8 // connections at once, busy or not
)

// message is one line of JSON from the inbox to the sender.
type message struct {
	T       string   `json:"t"`
	Have    []string `json:"have,omitempty"`
	Max     int64    `json:"max_bytes,omitempty"`
	Word    string   `json:"word,omitempty"`
	Receipt *Receipt `json:"receipt,omitempty"`
}

func writeMessage(w io.Writer, m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// readMessage reads one line of at most maxMessage bytes.
func readMessage(r *bufio.Reader) (message, error) {
	var m message
	b, err := r.ReadSlice('\n') // SECURITY: the reader's buffer is the limit (CWE-770)
	if err != nil {
		return m, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.More() {
		return m, refuse(RefusedMalformed, "the other machine sent an answer that cannot be read")
	}
	return m, nil
}

// stepConn gives every read and write its own time limit, so a slow transfer may take long but a dead one does not.
type stepConn struct{ net.Conn }

func (c stepConn) Read(p []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(stepWait))
	return c.Conn.Read(p)
}

func (c stepConn) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(stepWait))
	return c.Conn.Write(p)
}

// Inbox takes workspaces from other devices of the fleet. Fill in Receiver and call Serve.
type Inbox struct {
	Receiver
	// Audit gets one line per decision: fixed words, short ids and counts.
	Audit func(line string)
	// OnArrival, when set, is called for every finished workspace.
	OnArrival func(a *Arrived, in *Incoming)
}

func (b *Inbox) audit(peer, what string) {
	if b.Audit != nil {
		b.Audit("teleport audit: from=" + short(peer) + " " + what)
	}
}

// short is the beginning of a key or id, enough to tell a person's own devices apart.
func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	if id == "" {
		return "unknown"
	}
	return id
}

// Serve answers on ln until ctx ends. ln must be a loopback listener (reach.ListenLoopback).
//
// Security: CWE-668; on any other address it refuses to start, so the inbox is reached through a port forward, whose own
// key list and port list were set by the person, or from this machine.
func (b *Inbox) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		return errors.New("the inbox listens on a loopback address only")
	}
	cfg, err := reach.DeviceServerTLS(b.Key, ALPN)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	pending, one := make(chan struct{}, maxPending), make(chan struct{}, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the inbox stopped listening")
		}
		select {
		case pending <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-pending }()
			defer c.Close()
			b.serve(ctx, c, cfg, one)
		})
	}
}

// serve handles one connection.
func (b *Inbox) serve(ctx context.Context, raw net.Conn, cfg *tls.Config, one chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, transferLimit)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	conn := tls.Server(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		b.audit("", "refused word=no_session") // a port scan, a wrong program, a session without the hybrid
		return
	}
	pub, _ := reach.PeerKey(conn.ConnectionState()) // DeviceServerTLS let no other session through
	peer := hex.EncodeToString(pub)
	_ = conn.SetDeadline(time.Time{})
	c := stepConn{conn}
	var mu sync.Mutex // the ticker below and this function both write
	say := func(m message) error {
		mu.Lock()
		defer mu.Unlock()
		return writeMessage(c, m)
	}
	no := func(err error, pack string) {
		word := Word(err)
		b.audit(peer, "refused word="+word+pack)
		if say(message{T: "refused", Word: word}) == nil {
			// Wait a moment for the other side to stop, so that its system does not throw the answer away.
			_ = conn.CloseWrite()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<20))
		}
	}
	// SECURITY: the session proved a key; now the fleet log says whether it belongs to one of the person's devices.
	if _, _, err := Members(b.Fleet, b.Now(), deviceHex(b.Key), peer); err != nil {
		no(err, "")
		return
	}
	select {
	case one <- struct{}{}:
		defer func() { <-one }()
	default:
		no(refuse(RefusedBusy, "another workspace is arriving"), "")
		return
	}
	if say(message{T: "ready", Have: b.Have(ctx), Max: b.MaxBytes}) != nil {
		return
	}
	br := bufio.NewReaderSize(c, 64<<10)
	if _, err := br.Peek(1); err != nil {
		return // the sender only wanted to know what is here
	}
	in, err := b.Accept(ctx, br, peer)
	if err != nil {
		no(err, "")
		return
	}
	pack := " pack=" + in.Manifest.PackID[:8]
	if say(message{T: "go"}) != nil {
		return
	}
	// Tell the sender every few seconds that this side is alive: writing out a large history takes a while.
	building, stop := context.WithCancel(ctx)
	ticking := make(chan struct{})
	go func() {
		defer close(ticking)
		t := time.NewTicker(waitEvery)
		defer t.Stop()
		for {
			select {
			case <-building.Done():
				return
			case <-t.C:
				if say(message{T: "wait"}) != nil {
					return
				}
			}
		}
	}()
	a, err := in.Unpack(ctx, br)
	stop()
	<-ticking
	if err != nil {
		no(err, pack)
		return
	}
	b.audit(peer, "arrived"+pack)
	_ = say(message{T: "done", Receipt: &a.Receipt})
	_ = conn.CloseWrite()
	if b.OnArrival != nil { // after the receipt is out: a caller that stops the inbox now does not cut it off
		b.OnArrival(a, in)
	}
}

// Ready is what an inbox says about itself.
type Ready struct {
	Have []string // commits it has
	Max  int64    // largest pack it takes, in bytes
}

// session opens the TLS session with the device to and reads its first answer.
func session(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, to string) (*tls.Conn, *bufio.Reader, *Ready, error) {
	pub, err := hex.DecodeString(to)
	if err != nil {
		return nil, nil, nil, refuse(RefusedMalformed, "the device key is not 64 hex characters")
	}
	cfg, err := reach.DeviceClientTLS(key, ALPN, pub)
	if err != nil {
		return nil, nil, nil, refuse(RefusedMalformed, "the device key is not an Ed25519 key")
	}
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, nil, nil, refuse(RefusedFailed, "no session with that device: %s", handshakeText(err))
	}
	_ = conn.SetDeadline(time.Time{})
	br := bufio.NewReaderSize(stepConn{conn}, maxMessage)
	m, err := next(br)
	if err != nil {
		return nil, nil, nil, err
	}
	if m.T != "ready" || m.Max <= 0 || len(m.Have) > maxHave {
		return nil, nil, nil, refuse(RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	return conn, br, &Ready{Have: m.Have, Max: m.Max}, nil
}

// handshakeText says why a session did not come about. The texts of this module's own checks are kept; anything else is
// one sentence, because the error may hold bytes the other side chose (CWE-117).
func handshakeText(err error) string {
	switch text := cleanLine(err.Error()); {
	case errors.Is(err, reach.ErrPostQuantumRequired):
		return "it has no post-quantum key exchange; is an old program answering there?"
	case text == reach.DeviceKeyMismatch:
		return "another device answered than the one you named"
	default:
		return "nothing that takes workspaces answered there. Is the other machine running \"accept\", and is the port forward open?"
	}
}

// next returns the next message that is not "wait"; a refusal becomes an error with the word the other side sent.
func next(br *bufio.Reader) (message, error) {
	for {
		m, err := readMessage(br)
		var r *Refusal
		switch {
		case errors.As(err, &r):
			return m, err
		case err != nil:
			return m, refuse(RefusedCut, "the connection to the other machine ended")
		case m.T == "refused":
			// SECURITY: only a word from the list is believed, and only as a word (CWE-117).
			if !slices.Contains(refusalWords, m.Word) {
				return m, refuse(RefusedFailed, "the other machine refused for a reason this version does not know")
			}
			return m, &Refusal{Word: m.Word, Detail: "the other machine refused: " + refusalText(m.Word)}
		case m.T != "wait":
			return m, nil
		}
	}
}

// Ask finds out what the inbox behind conn has and takes. It closes conn.
func Ask(ctx context.Context, conn net.Conn, key ed25519.PrivateKey, to string) (*Ready, error) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	c, _, ready, err := session(ctx, conn, key, to)
	if err != nil {
		return nil, err
	}
	_ = c.CloseWrite()
	return ready, nil
}

// Send hands p to the inbox behind raw and returns its receipt. It closes raw. progress, when set, gets the number of
// bytes that were sent so far. When err is set, maybe says whether the workspace may be there all the same: the whole pack
// went out, but no proper answer came back.
//
// Security: the receipt counts only with the signature of the device the pack is for, and only for this pack (CWE-345).
func Send(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, p *Pack, progress func(sent, of int64)) (r *Receipt, maybe bool, err error) {
	defer raw.Close()
	ctx, cancel := context.WithTimeout(ctx, transferLimit)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	conn, br, _, err := session(ctx, raw, key, p.Manifest.To)
	if err != nil {
		return nil, false, err
	}
	c := stepConn{conn}
	_, _ = c.Write(p.Head()) // when this fails, the answer below says why
	if m, err := next(br); err != nil {
		return nil, false, err
	} else if m.T != "go" {
		return nil, false, refuse(RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	// The answer is read while the pack is being sent, so a refusal in the middle ends the sending at once.
	type answer struct {
		m   message
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		m, err := next(br)
		answered <- answer{m, err}
		if err != nil {
			_ = raw.Close()
		}
	}()
	werr := p.WriteBody(&countWriter{w: c, of: p.Size(), sent: int64(len(p.Head())), tell: progress})
	var own *Refusal
	if errors.As(werr, &own) {
		return nil, false, werr // this machine's own temporary files; the other one gets half a pack and drops it
	}
	a := <-answered
	if maybe = werr == nil && a.m.T != "refused"; a.err != nil {
		return nil, maybe, a.err
	}
	if r = a.m.Receipt; a.m.T != "done" || r == nil || werr != nil {
		return nil, maybe, refuse(RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	if err := r.check(); err != nil {
		return nil, maybe, err
	}
	if m := &p.Manifest; r.PackID != m.PackID || r.Digest != p.Digest || r.From != m.From || r.To != m.To {
		return nil, maybe, refuse(RefusedForged, "the receipt is not for this pack")
	}
	return r, false, nil
}

// countWriter reports how much was written.
type countWriter struct {
	w        io.Writer
	sent, of int64
	tell     func(sent, of int64)
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if c.sent += int64(n); c.tell != nil {
		c.tell(c.sent, c.of)
	}
	return n, err
}

// refusalText is the sentence a person reads for a word from the other machine.
func refusalText(word string) string {
	switch word {
	case RefusedNotMember:
		return "this device is not in its copy of the fleet log. Run \"p2pnode --fleet-op sync\" there"
	case RefusedRemoved:
		return "this device was removed from the fleet"
	case RefusedSelf:
		return "it is not a member of its own fleet log any more"
	case RefusedOtherFleet:
		return "it belongs to another fleet"
	case RefusedNotForMe:
		return "the pack is for another device"
	case RefusedTime:
		return "the pack is too old, or one of the two clocks is wrong"
	case RefusedReplay:
		return "this pack arrived there before"
	case RefusedTooLarge:
		return "the workspace is larger than it takes"
	case RefusedExists:
		return "the folder is there already"
	case RefusedBaseMissing:
		return "it does not have the commits the pack builds on"
	case RefusedBusy:
		return "another workspace is arriving there right now"
	case RefusedForged, RefusedCut, RefusedBundle, RefusedMismatch, RefusedMalformed:
		return "the pack did not arrive the way it was made. Nothing was kept there"
	case RefusedFailed:
		return "it could not write the workspace (disk full, no git, a file in use). Look at its own messages"
	default:
		return "a file or a name in the workspace is not allowed there"
	}
}
