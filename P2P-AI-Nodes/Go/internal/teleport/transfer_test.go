package teleport

// transfer_test.go -- a workspace over the network: the whole way, who is let in, a carrier that records, cuts and changes
// bytes, inboxes and senders that do not keep to the protocol. Loopback only. The way through a real relay with the real
// programs is cmd/p2pnode/teleport_test.go.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// inbox is a running Inbox of one machine.
type inbox struct {
	addr    string
	stop    context.CancelFunc
	ended   chan struct{}
	mu      sync.Mutex
	lines   []string
	arrived []string
}

func (b *inbox) audit() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.lines, "\n")
}

// folders waits until n workspaces arrived and returns them. A sender has its receipt a moment before the inbox is told.
func (b *inbox) folders(t *testing.T, n int) []string {
	t.Helper()
	for range 1000 {
		b.mu.Lock()
		got := append([]string(nil), b.arrived...)
		b.mu.Unlock()
		if len(got) >= n {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d workspaces did not arrive", n)
	return nil
}

// wait waits until the audit has a line with text.
func (b *inbox) wait(t *testing.T, text string) {
	t.Helper()
	for range 1000 {
		if strings.Contains(b.audit(), text) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no audit line with %q in:\n%s", text, b.audit())
}

func (m *machine) inbox(t *testing.T, change func(b *Inbox)) *inbox {
	t.Helper()
	ln, err := reach.ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &inbox{addr: ln.Addr().String(), stop: cancel, ended: make(chan struct{})}
	box := &Inbox{Receiver: *m.receiver(), Audit: func(l string) { run.mu.Lock(); run.lines = append(run.lines, l); run.mu.Unlock() },
		OnArrival: func(a *Arrived, _ *Incoming) {
			run.mu.Lock()
			run.arrived = append(run.arrived, a.Folder)
			run.mu.Unlock()
		}}
	if change != nil {
		change(box)
	}
	go func() {
		defer close(run.ended)
		if err := box.Serve(ctx, ln); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { cancel(); <-run.ended })
	return run
}

func dial(t testing.TB, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// carrier stands between two machines like a relay: each gets every chunk of bytes with its direction and the number of
// bytes that went that way before, and returns what is passed on; nil ends the connection.
func carrier(t *testing.T, target string, each func(up bool, at int, b []byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			pass := func(dst, src net.Conn, isUp bool) {
				defer dst.Close()
				defer src.Close()
				buf, at := make([]byte, 16<<10), 0
				for {
					n, err := src.Read(buf)
					if n > 0 {
						out := each(isUp, at, bytes.Clone(buf[:n]))
						if at += n; out == nil {
							return
						}
						if _, err := dst.Write(out); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}
			go pass(up, c, true)
			go pass(c, up, false)
		}
	}()
	return ln.Addr().String()
}

func TestTransfer(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	ctx := context.Background()
	repo, clone := big(t, a, b)
	const marker = "the relay must never read this line"
	put(t, repo, "notes/"+strings.ReplaceAll(marker, " ", "-")+".txt", marker+"\n")
	box := b.inbox(t, func(x *Inbox) { x.Clones, x.MaxBytes = []string{clone}, 64<<20 })
	var mu sync.Mutex
	var seen bytes.Buffer
	relay := carrier(t, box.addr, func(_ bool, _ int, b []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		seen.Write(b)
		return b
	})

	ready, err := Ask(ctx, dial(t, relay), a.key, b.pub)
	if err != nil || ready.Max != 64<<20 || len(ready.Have) == 0 {
		t.Fatalf("%+v %v", ready, err)
	}
	o := options(a, b, repo)
	o.Have = ready.Have
	p, _ := pack(t, a, o)
	last := int64(0)
	r, maybe, err := Send(ctx, dial(t, relay), a.key, p, func(sent, of int64) {
		if sent <= last || of != p.Size() {
			t.Errorf("progress %d of %d after %d", sent, of, last)
		}
		last = sent
	})
	if err != nil || maybe || last != p.Size() {
		t.Fatalf("%+v %t %v, %d of %d bytes", r, maybe, err, last, p.Size())
	}
	folder := filepath.Join(b.into, r.Folder)
	if got := box.folders(t, 1); got[0] != folder {
		t.Fatalf("arrived: %q, receipt: %+v", got, r)
	}
	s, err := Settle(ctx, a.log, r, a.pub, "work", time.Now())
	if err != nil || s.State != StateMoved {
		t.Fatalf("%+v %v", s, err)
	}
	same(t, repo, folder)

	// What went over the wire is not readable, and what was written down is fixed words and short ids. (The name of the
	// protocol is in the hello of this session. A relay does not see that hello: it lies inside the port forward's session.)
	mu.Lock()
	wire := seen.Bytes()
	mu.Unlock()
	for _, secret := range []string{marker, strings.ReplaceAll(marker, " ", "-"), "Mein Projekt", "NXTELEPORT", p.Manifest.Head, p.Manifest.PackID, a.pub, b.pub, "PACK"} {
		if bytes.Contains(wire, []byte(secret)) {
			t.Errorf("%q can be read between the two machines", secret)
		}
	}
	if len(wire) < int(p.Size()) {
		t.Fatalf("the recorder has %d bytes only", len(wire))
	}
	want := "teleport audit: from=" + a.pub[:12] + " arrived pack=" + p.Manifest.PackID[:8]
	if got := box.audit(); got != want {
		t.Fatalf("audit: %q, want %q", got, want)
	}

	// The same pack again: refused, and the sender knows for certain that it is not there twice.
	_, maybe, err = Send(ctx, dial(t, relay), a.key, p, nil)
	if Word(err) != RefusedReplay || maybe || !strings.Contains(err.Error(), "arrived there before") {
		t.Fatalf("%t %v", maybe, err)
	}
}

// A carrier that cuts the line or changes a byte, at many places and in both directions, never gets a workspace made from
// something else, and never leaves half of one. The same pack still goes through afterwards.
func TestCarrierCutsAndChanges(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	ctx := context.Background()
	repo := small(t, a.dir)
	put(t, repo, "random.bin", string(noise(300<<10)))
	p, _ := pack(t, a, options(a, b, repo))
	box := b.inbox(t, nil)
	clean := untouched(t, b)
	total := int(p.Size())
	for _, up := range []bool{true, false} {
		places := []int{0, 100, 700, 1500, 2500, 6000, total / 3, total - 1000}
		if !up {
			places = []int{0, 60, 1000, 1500}
		}
		for _, at := range places {
			for _, cut := range []bool{true, false} {
				hit := false
				relay := carrier(t, box.addr, func(isUp bool, pos int, chunk []byte) []byte {
					if isUp == up && !hit && pos+len(chunk) > at {
						if hit = true; cut {
							return nil
						}
						chunk[at-pos] ^= 0x10
					}
					return chunk
				})
				r, maybe, err := Send(ctx, dial(t, relay), a.key, p, nil)
				if err == nil {
					t.Fatalf("up=%t at=%d cut=%t: it went through: %+v", up, at, cut, r)
				}
				// Once every byte has left this machine, the sender cannot know; before the pack's content it can.
				if maybe && up && at < len(p.Head()) {
					t.Fatalf("up=%t at=%d cut=%t: nothing can have arrived: %v", up, at, cut, err)
				}
			}
		}
	}
	box.stop()
	<-box.ended // every connection is done
	clean(t)
	box = b.inbox(t, nil)
	if _, _, err := Send(ctx, dial(t, box.addr), a.key, p, nil); err != nil {
		t.Fatalf("the pack is used up: %v", err)
	}

	// The answer alone is lost: the sender does not know, says so, and the receipt in the other machine's log settles it.
	p, _ = pack(t, a, options(a, b, repo))
	answered := 0
	relay := carrier(t, box.addr, func(isUp bool, pos int, chunk []byte) []byte {
		if !isUp {
			if answered++; len(chunk) > 500 && pos > 1500 { // the receipt is the only long message after the handshake
				return nil
			}
		}
		return chunk
	})
	_, maybe, err := Send(ctx, dial(t, relay), a.key, p, nil)
	if err == nil || !maybe {
		t.Fatalf("%t %v", maybe, err)
	}
	rec, err := b.log.Find(p.Manifest.PackID, WayIn)
	if err != nil || rec.State != StateUnpacked || rec.Receipt == nil {
		t.Fatalf("%+v %v", rec, err)
	}
	if s, err := Settle(ctx, a.log, rec.Receipt, a.pub, "", time.Now()); err != nil || s.State != StateMoved {
		t.Fatalf("%+v %v", s, err)
	}
}

// noise is n bytes that do not compress.
func noise(n int) []byte {
	seed := ed25519.NewKeyFromSeed(make([]byte, 32))
	var b []byte
	for i := 0; len(b) < n; i++ {
		b = append(b, ed25519.Sign(seed, fmt.Appendf(nil, "%d", i))...)
	}
	return b[:n]
}

func TestInboxRefuses(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	stranger := newMachine(t)
	ctx := context.Background()
	repo := small(t, a.dir)
	box := b.inbox(t, func(x *Inbox) { x.MaxBytes = 100 << 10 })
	clean := untouched(t, b)
	p, _ := pack(t, a, options(a, b, repo))

	// Not a member.
	_, err := Ask(ctx, dial(t, box.addr), stranger.key, b.pub)
	refusedAs(t, err, RefusedNotMember)
	if !strings.Contains(err.Error(), "--fleet-op sync") {
		t.Errorf("no help for the person: %v", err)
	}
	// A member that hands in a pack somebody else signed.
	_, _, err = Send(ctx, dial(t, box.addr), c.key, p, nil)
	refusedAs(t, err, RefusedForged)
	// Another device than the one that is meant answers: the sender goes away before it says anything.
	x := *p
	x.Manifest.To = c.pub
	_, maybe, err := Send(ctx, dial(t, box.addr), a.key, &x, nil)
	if Word(err) != RefusedFailed || maybe || !strings.Contains(err.Error(), "another device answered") {
		t.Fatalf("%t %v", maybe, err)
	}
	// Too large, found on the description: the content is never sent.
	put(t, repo, "random.bin", string(noise(200<<10)))
	p2, _ := pack(t, a, options(a, b, repo))
	sent := int64(0)
	_, maybe, err = Send(ctx, dial(t, box.addr), a.key, p2, func(n, _ int64) { sent = n })
	if refusedAs(t, err, RefusedTooLarge); maybe || sent != 0 {
		t.Fatalf("%d bytes were sent, %t", sent, maybe)
	}
	// Refused only after everything arrived: the word still comes through.
	d := newDraft(t, a, b, small(t, t.TempDir()))
	d.m.Tree.SHA256 = strings.Repeat("0", 64)
	lie := asPack(t, a, d)
	_, maybe, err = Send(ctx, dial(t, box.addr), a.key, lie, nil)
	if refusedAs(t, err, RefusedMismatch); maybe {
		t.Fatal("a refusal is an answer")
	}
	// A removed member, from the moment b knows.
	c.op(fleet.KindRemove, a.pub, "")
	c.sync(b)
	_, _, err = Send(ctx, dial(t, box.addr), a.key, p, nil)
	refusedAs(t, err, RefusedRemoved)

	// Programs that speak something else.
	for name, talk := range map[string]func(c net.Conn){
		"a port scan": func(net.Conn) {},
		"a browser":   func(c net.Conn) { _, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n") },
		"noise":       func(c net.Conn) { _, _ = c.Write(noise(4000)) },
		"TLS without a certificate": func(c net.Conn) {
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{ALPN}, MinVersion: tls.VersionTLS13}) // #nosec G402 -- a stranger in a test
			_ = tc.Handshake()
			_, _ = tc.Read(make([]byte, 10))
		},
		"TLS without the hybrid": func(c net.Conn) {
			cfg, err := reach.DeviceClientTLS(a.key, ALPN, b.key.Public().(ed25519.PublicKey))
			if err != nil {
				t.Error(err)
				return
			}
			cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			tc := tls.Client(c, cfg)
			if err := tc.Handshake(); err == nil {
				if _, err := tc.Read(make([]byte, 10)); err == nil {
					t.Error("a session without the post-quantum hybrid was accepted")
				}
			}
		},
		"another protocol name": func(c net.Conn) {
			cfg, err := reach.DeviceClientTLS(a.key, "nexus-portfwd/1", b.key.Public().(ed25519.PublicKey))
			if err != nil {
				t.Error(err)
				return
			}
			if err := tls.Client(c, cfg).Handshake(); err == nil {
				t.Error("a session for another service was accepted")
			}
		},
	} {
		before := strings.Count(box.audit(), "word=no_session")
		conn := dial(t, box.addr)
		talk(conn)
		_ = conn.Close()
		for i := 0; strings.Count(box.audit(), "word=no_session") == before; i++ {
			if i > 1200 {
				t.Fatalf("%s: no audit line", name)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	clean(t)
	line := regexp.MustCompile(`^teleport audit: from=([0-9a-f]{12}|unknown) (refused word=[a-z_]+( pack=[0-9a-f]{8})?|arrived pack=[0-9a-f]{8})$`)
	for _, l := range strings.Split(box.audit(), "\n") {
		if !line.MatchString(l) {
			t.Errorf("audit line in another form: %q", l)
		}
	}
	if err := (&Inbox{Receiver: *b.receiver()}).Serve(ctx, listenAll(t)); err == nil {
		t.Error("an inbox listens on every address")
	}
}

// asPack makes something Send can send from a draft.
func asPack(t *testing.T, a *machine, d *draft) *Pack {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, "bundle", string(d.bundle))
	put(t, dir, "files", strings.Join(d.files, ""))
	p := &Pack{Manifest: d.m, private: dir, done: func() {}}
	var err error
	if p.head, p.Digest, err = sealHead(a.key, &d.m); err != nil {
		t.Fatal(err)
	}
	return p
}

func listenAll(t *testing.T) net.Listener {
	ln, err := net.Listen("tcp", ":0") // #nosec G102 -- the test wants a listener that has to be refused
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// One workspace at a time; a sender that stops in the middle does not keep the place, and stopping the inbox leaves
// nothing behind.
func TestInboxOneAtATime(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	ctx := context.Background()
	repo := small(t, a.dir)
	put(t, repo, "random.bin", string(noise(300<<10)))
	p, _ := pack(t, a, options(a, b, repo))
	box := b.inbox(t, nil)
	clean := untouched(t, b)

	hold := make(chan struct{})
	reached := make(chan struct{})
	var once sync.Once
	slow := carrier(t, box.addr, func(up bool, pos int, chunk []byte) []byte {
		if up && pos > 100<<10 {
			once.Do(func() { close(reached) })
			<-hold
			return nil
		}
		return chunk
	})
	result := make(chan error, 1)
	first := dial(t, slow)
	go func() {
		_, _, err := Send(ctx, first, a.key, p, nil)
		result <- err
	}()
	<-reached
	_, err := Ask(ctx, dial(t, box.addr), a.key, b.pub)
	refusedAs(t, err, RefusedBusy)
	close(hold)
	if err := <-result; Word(err) != RefusedCut {
		t.Fatal(err)
	}
	box.wait(t, "word=cut")
	for i := 0; ; i++ { // the place is free again a moment after the line was cut
		if _, err := Ask(ctx, dial(t, box.addr), a.key, b.pub); err == nil {
			break
		} else if Word(err) != RefusedBusy || i > 500 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	clean(t)

	// The person stops the inbox while a workspace is arriving.
	reached2 := make(chan struct{})
	var once2 sync.Once
	slow = carrier(t, box.addr, func(up bool, pos int, chunk []byte) []byte {
		if up && pos > 100<<10 {
			once2.Do(func() { close(reached2) })
			<-box.ended
		}
		return chunk
	})
	second := dial(t, slow)
	go func() {
		_, _, err := Send(ctx, second, a.key, p, nil)
		result <- err
	}()
	<-reached2
	box.stop()
	<-box.ended
	if err := <-result; err == nil {
		t.Fatal("it went through")
	}
	clean(t)
}

// An inbox that is a member of the fleet and lies: the sender believes nothing but a receipt with the right signature for
// this pack, and shows no text of the other side.
func TestHostileInbox(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	p, _ := pack(t, a, options(a, b, small(t, a.dir)))
	good := signReceipt(b.key, &p.Manifest, p.Digest, "project", time.Now())
	receipt := func(change func(r *Receipt)) string {
		r := good
		change(&r)
		raw, _ := json.Marshal(message{T: "done", Receipt: &r})
		return string(raw) + "\n"
	}
	ready, goAhead := `{"t":"ready","max_bytes":1000000}`+"\n", `{"t":"go"}`+"\n"
	for name, tc := range map[string]struct {
		word  string
		maybe bool
		says  []string // before the head, after the head, after the body
	}{
		"nothing":                {RefusedCut, false, nil},
		"nothing after the head": {RefusedCut, false, []string{ready}},
		"nothing after the pack": {RefusedCut, true, []string{ready, goAhead}},
		"a very long line":       {RefusedCut, false, []string{strings.Repeat("a", 1<<20)}},
		"no JSON":                {RefusedMalformed, false, []string{"hello\n"}},
		"an unknown field":       {RefusedMalformed, false, []string{`{"t":"ready","max_bytes":5,"x":1}` + "\n"}},
		"no size":                {RefusedMalformed, false, []string{`{"t":"ready"}` + "\n"}},
		"300 commits":            {RefusedMalformed, false, []string{`{"t":"ready","max_bytes":5,"have":[""` + strings.Repeat(`,""`, 300) + "]}\n"}},
		"no before the pack":     {RefusedReplay, false, []string{ready, `{"t":"refused","word":"used_before"}` + "\n"}},
		"no after the pack":      {RefusedMismatch, false, []string{ready, goAhead, `{"t":"refused","word":"mismatch"}` + "\n"}},
		"a word with colour":     {RefusedFailed, false, []string{ready, `{"t":"refused","word":"\u001b[31mred"}` + "\n"}},
		"done before the pack":   {RefusedMalformed, false, []string{ready, receipt(func(*Receipt) {})}},
		"done without a receipt": {RefusedMalformed, true, []string{ready, goAhead, `{"t":"done"}` + "\n"}},
		"a receipt for another pack": {RefusedForged, true, []string{ready, goAhead, receipt(func(r *Receipt) {
			*r = signReceipt(b.key, &Manifest{PackID: strings.Repeat("0", 32), From: a.pub, To: b.pub}, p.Digest, "x", time.Now())
		})}},
		"a receipt of another manifest": {RefusedForged, true, []string{ready, goAhead, receipt(func(r *Receipt) { *r = signReceipt(b.key, &p.Manifest, strings.Repeat("0", 64), "x", time.Now()) })}},
		"a receipt signed by another":   {RefusedForged, true, []string{ready, goAhead, receipt(func(r *Receipt) { *r = signReceipt(c.key, &p.Manifest, p.Digest, "x", time.Now()) })}},
		"a changed receipt":             {RefusedForged, true, []string{ready, goAhead, receipt(func(r *Receipt) { r.Folder = "y" })}},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cfg, err := reach.DeviceServerTLS(b.key, ALPN)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				s := tls.Server(raw, cfg)
				for i, text := range tc.says {
					switch i {
					case 1:
						_, _ = io.CopyN(io.Discard, s, int64(len(p.Head())))
					case 2:
						_, _ = io.CopyN(io.Discard, s, p.Size()-int64(len(p.Head())))
					}
					if _, err := io.WriteString(s, text); err != nil {
						return
					}
				}
				if len(tc.says) == 2 && tc.says[1] == goAhead { // takes the pack and goes away
					_, _ = io.CopyN(io.Discard, s, p.Size()-int64(len(p.Head())))
				} else if len(tc.says) == 0 {
					_ = s.Handshake()
				}
				_ = s.CloseWrite()
				_, _ = io.Copy(io.Discard, s)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, maybe, err := Send(ctx, dial(t, ln.Addr().String()), a.key, p, nil)
			if refusedAs(t, err, tc.word); maybe != tc.maybe {
				t.Errorf("may have arrived: %t, want %t", maybe, tc.maybe)
			}
			if strings.ContainsAny(err.Error(), "\x1b") {
				t.Errorf("text of the other side is shown: %q", err)
			}
		})
	}
}

func TestReadMessage(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(`{"t":"go"}`+"\n"+`{"t":"x"}{"t":"y"}`+"\n"), maxMessage)
	if m, err := readMessage(r); err != nil || m.T != "go" {
		t.Fatal(m, err)
	}
	if _, err := readMessage(r); err == nil {
		t.Fatal("two messages in one line")
	}
	b, _ := json.Marshal(message{T: "ready", Have: make([]string, maxHave), Max: MaxMaxPack})
	if len(b)+maxHave*40 > maxMessage {
		t.Fatalf("a full list of commits does not fit into a message: %d", len(b)+maxHave*40)
	}
}

// Every word one machine can say has a sentence of its own for the person at the other one, or the general one.
func TestRefusalTexts(t *testing.T) {
	for _, w := range refusalWords {
		if refusalText(w) == "" || strings.Contains(refusalText(w), w+")") {
			t.Error(w)
		}
	}
	if Word(nil) != "" || Word(os.ErrClosed) != RefusedFailed {
		t.Error("words")
	}
	if _, err := hex.DecodeString(strings.Repeat("0", 32)); err != nil {
		t.Error(err)
	}
}
