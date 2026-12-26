package fleetview

// link_test.go -- the exchange between two machines, with members that lie, replay, flood or were removed, and with
// strangers.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func TestLayoutOfAnotherMachine(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.serve(&Server{Layout: b.ls, Changes: true})
	edit(t, b.ls, Edit{Workspace: "shop", Title: "Shop"})
	ctx := context.Background()
	l, err := a.client(b).GetLayout(ctx)
	must(t, err)
	next, err := Edit{Workspace: "shop", Tab: "t1", Title: "Fix login", State: "working"}.Apply(l)
	must(t, err)
	next.Rev, next.Updated = 1000, 5 // whoever changes it does not choose these
	got, err := a.client(b).PutLayout(ctx, l.Tag(), next)
	must(t, err)
	here, err := b.ls.Load()
	must(t, err)
	if got.Rev != 2 || got.Tag() != here.Tag() || here.Workspaces[0].Tabs[0].Title != "Fix login" || here.Updated < time.Now().Unix()-60 {
		t.Fatalf("%+v %+v", got, here)
	}
	// The same change again (a replay) and a change to an old version.
	_, err = a.client(b).PutLayout(ctx, l.Tag(), next)
	refusedAs(t, err, RefusedConflict)
	if !strings.Contains(b.audits(), "from="+a.pub[:12]+" layout changed rev=2") || strings.Contains(b.audits(), "login") {
		t.Errorf("audit: %s", b.audits())
	}
}

func TestOnlyWhatIsShared(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	b.serve(&Server{Layout: b.ls})
	c.serve(&Server{Usage: c.us})
	ctx := context.Background()
	l, err := a.client(b).GetLayout(ctx)
	must(t, err)
	_, err = a.client(b).PutLayout(ctx, l.Tag(), l)
	refusedAs(t, err, RefusedNoChanges)
	// Not only the polite client keeps to it.
	if m := b.raw(t, a, `{"t":"layout_put","expect":"none","layout":{"v":1,"rev":0,"updated":0,"workspaces":[]}}`); m.Word != RefusedNoChanges {
		t.Errorf("%+v", m)
	}
	_, err = a.client(b).SyncUsage(ctx, a.us)
	refusedAs(t, err, RefusedNotShared)
	if m := b.raw(t, a, `{"t":"usage_sync","same":true}`); m.Word != RefusedNotShared {
		t.Errorf("%+v", m)
	}
	_, err = a.client(c).GetLayout(ctx)
	refusedAs(t, err, RefusedNotShared)
	if m := c.raw(t, a, `{"t":"layout_get"}`); m.Word != RefusedNotShared {
		t.Errorf("%+v", m)
	}
	if !b.ls.file.missing() || !b.us.file.missing() {
		t.Error("something was written")
	}
}

func TestSyncUsage(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	b.serve(&Server{Usage: b.us})
	a.didUse("m", 1, 10, 100)
	b.didUse("m", 2, 20, 200)
	b.didUse("n", 1, 1, 1)
	ctx := context.Background()
	did, err := a.client(b).SyncUsage(ctx, a.us)
	must(t, err)
	if *did != (Synced{Sent: 1, Received: 2}) {
		t.Fatalf("%+v", did)
	}
	for _, m := range []*machine{a, b} {
		if rep := m.report(Filter{}); rep.Total != (Amount{Calls: 4, TokensIn: 31, TokensOut: 301}) || len(rep.Machines) != 2 {
			t.Errorf("%+v", rep)
		}
	}
	// Again: nothing travels, nothing changes. Then only the side with something new sends.
	did, err = a.client(b).SyncUsage(ctx, a.us)
	must(t, err)
	if *did != (Synced{}) {
		t.Errorf("%+v", did)
	}
	b.didUse("m", 1, 0, 0)
	did, err = a.client(b).SyncUsage(ctx, a.us)
	must(t, err)
	if *did != (Synced{Received: 2}) || a.report(Filter{}).Total.Calls != 5 {
		t.Errorf("%+v %+v", did, a.report(Filter{}))
	}
	// Records travel only from the machine they are about: c gets nothing of a from b.
	_, err = c.client(b).SyncUsage(ctx, c.us)
	must(t, err)
	if rep := c.report(Filter{}); rep.Total.Calls != 4 || len(rep.Machines) != 2 {
		t.Errorf("%+v", rep)
	}
}

// raw opens a proper session with the server s as the machine from and sends one line; it returns the answer to it.
func (s *machine) raw(t *testing.T, from *machine, line string) message {
	t.Helper()
	conn, br := s.session(t, from)
	defer conn.Close()
	m, err := readMessage(br)
	must(t, err)
	if m.T != "ready" {
		return m
	}
	_, _ = io.WriteString(conn, line+"\n")
	_ = conn.CloseWrite()
	m, err = readMessage(br)
	must(t, err)
	return m
}

func (s *machine) session(t *testing.T, from *machine) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	pub, _ := hex.DecodeString(s.pub)
	cfg, err := reach.DeviceClientTLS(from.key, ALPN, pub)
	must(t, err)
	c, err := net.Dial("tcp", s.addr)
	must(t, err)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	conn := tls.Client(c, cfg)
	must(t, conn.Handshake())
	return conn, bufio.NewReader(conn)
}

// A member that lies: records with somebody else's name, records of another machine, old records, broken text.
func TestMemberThatLies(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, liar := ms[0], ms[1], ms[2]
	b.serve(&Server{Usage: b.us, Layout: b.ls, Changes: true})
	a.didUse("m", 1, 10, 100)
	_, err := a.client(b).SyncUsage(context.Background(), a.us)
	must(t, err)
	before, _ := os.ReadFile(b.us.file.path)

	ownJSON, _ := json.Marshal(a.own())
	forged := a.own()
	forged[0].N, forged[0].Calls = 99, 999
	forgedJSON, _ := json.Marshal(forged)
	for name, line := range map[string]string{
		"a device in the question": `{"t":"usage_sync","device":"` + a.pub + `","records":` + string(forgedJSON) + `}`,
		"a device in a record":     `{"t":"usage_sync","records":[{"device":"` + a.pub + `",` + string(forgedJSON[2:]) + `}`,
		"a title that is a path":   `{"t":"layout_put","expect":"none","layout":{"v":1,"rev":0,"updated":0,"workspaces":[{"id":"a","title":"/etc/passwd","state":"open","tabs":[]}]}}`,
		"a control character":      `{"t":"layout_put","expect":"none","layout":{"v":1,"rev":0,"updated":0,"workspaces":[{"id":"a","title":"\u001b[2J","state":"open","tabs":[]}]}}`,
		"broken UTF-8":             "{\"t\":\"layout_put\",\"expect\":\"none\",\"layout\":{\"v\":1,\"rev\":0,\"updated\":0,\"workspaces\":[{\"id\":\"a\",\"title\":\"\xff\xfe\",\"state\":\"open\",\"tabs\":[]}]}}",
		"no tag":                   `{"t":"layout_put","layout":{"v":1,"rev":0,"updated":0,"workspaces":[]}}`,
		"no layout":                `{"t":"layout_put","expect":"none"}`,
		"an unknown question":      `{"t":"shell"}`,
		"no JSON":                  "GET / HTTP/1.1",
		"two values":               `{"t":"layout_get"}{"t":"layout_get"}`,
		"a wrong type":             `{"t":"usage_sync","records":{"a":1}}`,
	} {
		if m := b.raw(t, liar, line); m.T != "refused" || m.Word != RefusedMalformed {
			t.Errorf("%s: %+v", name, m)
		}
	}
	if m := b.raw(t, liar, `{"t":"usage_sync","have":"`+strings.Repeat("x", maxLine+10)+`"}`); m.Word != RefusedTooLarge {
		t.Errorf("too long: %+v", m)
	}
	if now, _ := os.ReadFile(b.us.file.path); string(now) != string(before) || !b.ls.file.missing() {
		t.Fatal("a refused question changed a file")
	}

	// Records of a that the liar sends as its own are filed under the liar. Those of a stay as they are.
	if m := b.raw(t, liar, `{"t":"usage_sync","records":`+string(forgedJSON)+`}`); m.T != "usage" {
		t.Fatalf("%+v", m)
	}
	rs, err := b.us.Of(a.pub)
	must(t, err)
	if x, _ := json.Marshal(rs); string(x) != string(ownJSON) {
		t.Fatalf("somebody else changed the records of a: %s", x)
	}
	if rs, _ := b.us.Of(liar.pub); len(rs) != 1 || rs[0].Calls != 999 {
		t.Fatalf("%+v", rs)
	}

	// A replay of an old version of its own records changes nothing.
	older, _ := json.Marshal([]Record{func() Record { r := forged[0]; r.N, r.Calls = 1, 1; return r }()})
	for range 3 {
		if m := b.raw(t, liar, `{"t":"usage_sync","records":`+string(older)+`}`); m.T != "usage" {
			t.Fatalf("%+v", m)
		}
	}
	if rs, _ := b.us.Of(liar.pub); len(rs) != 1 || rs[0].Calls != 999 {
		t.Fatalf("a replay won: %+v", rs)
	}
	for _, line := range strings.Split(b.audits(), "\n") {
		if strings.Contains(line, a.pub) || strings.ContainsAny(line, "\x1b\xff") || strings.Contains(line, "passwd") {
			t.Errorf("audit line %q", line)
		}
	}
}

func TestRemovedDeviceAndStranger(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, gone := ms[0], ms[1], ms[2]
	b.serve(&Server{Usage: b.us, Layout: b.ls, Changes: true})
	ctx := context.Background()
	gone.didUse("m", 5, 0, 0)
	_, err := gone.client(b).SyncUsage(ctx, gone.us)
	must(t, err)

	// A session that is open while the removal arrives: the change is refused all the same.
	conn, br := b.session(t, gone)
	defer conn.Close()
	if m, err := readMessage(br); err != nil || m.T != "ready" {
		t.Fatal(m, err)
	}
	b.op(fleet.KindRemove, gone.pub, "", a) // the removed machine does not know it yet
	_, _ = io.WriteString(conn, `{"t":"layout_put","expect":"none","layout":{"v":1,"rev":0,"updated":0,"workspaces":[]}}`+"\n")
	if m, err := readMessage(br); err != nil || m.Word != RefusedRemoved {
		t.Fatalf("%+v %v", m, err)
	}
	// And every new one.
	gone.didUse("m", 100, 0, 0)
	_, err = gone.client(b).SyncUsage(ctx, gone.us)
	refusedAs(t, err, RefusedRemoved)
	_, err = gone.client(b).GetLayout(ctx)
	refusedAs(t, err, RefusedRemoved)
	if rep := b.report(Filter{}); rep.NotMembers.Calls != 5 || rep.Total.Calls != 0 {
		t.Errorf("%+v", rep)
	}
	// Nothing goes out to it either.
	gone.serve(&Server{Usage: gone.us})
	_, err = b.client(gone).SyncUsage(ctx, b.us)
	refusedAs(t, err, RefusedRemoved)
	if gone.audits() != "" {
		t.Error("a connection to a removed machine was made")
	}

	// A machine of another fleet, and one that proves another key than it was asked for.
	other := newFleet(t, 1)[0]
	other.t = t
	if m := b.raw(t, other, `{"t":"layout_get"}`); m.Word != RefusedNotMember {
		t.Errorf("%+v", m)
	}
	cl := a.client(b)
	other.serve(&Server{Layout: other.ls})
	cl.Dial = func(context.Context) (net.Conn, error) { return net.Dial("tcp", other.addr) }
	_, err = cl.GetLayout(ctx)
	refusedAs(t, err, RefusedNoSession)
	if err == nil || !strings.Contains(err.Error(), "another device") {
		t.Errorf("%v", err)
	}
	// This machine itself is not another machine.
	_, err = b.client(b).SyncUsage(ctx, b.us)
	refusedAs(t, err, RefusedNotMember)
}

// A server that answers nonsense: the caller believes nothing it cannot check.
func TestServerThatLies(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	ln, err := reach.ListenLoopback("127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	b.addr = ln.Addr().String()
	cfg, err := reach.DeviceServerTLS(b.key, ALPN)
	must(t, err)
	answers := make(chan [2]string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			x := <-answers
			conn := tls.Server(c, cfg)
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			if conn.Handshake() == nil {
				_, _ = io.WriteString(conn, x[0]+"\n")
				if x[1] != "" {
					_, _ = bufio.NewReader(conn).ReadString('\n')
					_, _ = io.WriteString(conn, x[1]+"\n")
				}
				_ = conn.CloseWrite()
				_, _ = io.Copy(io.Discard, conn)
			}
			_ = c.Close()
		}
	}()
	ready := `{"t":"ready","share":["layout","usage"],"changes":true}`
	for _, x := range []struct{ ready, answer, want string }{
		{`{"t":"refused","word":"\u001b[31mowned"}`, "", RefusedFailed},
		{`{"t":"refused","word":"removed_device"}`, "", RefusedRemoved},
		{`{"t":"layout"}`, "", RefusedMalformed},
		{ready, `{"t":"layout"}`, RefusedMalformed},
		{ready, `{"t":"usage"}`, RefusedMalformed},
		{ready, `{"t":"layout","layout":{"v":1,"rev":1,"updated":1,"workspaces":[{"id":"a","title":"\u202ex","state":"open","tabs":[]}]}}`, RefusedMalformed},
		{ready, strings.Repeat("x", maxLine+1), RefusedTooLarge},
	} {
		answers <- [2]string{x.ready, x.answer}
		_, err := a.client(b).GetLayout(context.Background())
		refusedAs(t, err, x.want)
		if strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "owned") {
			t.Errorf("text of the other machine is shown: %q", err)
		}
	}
	answers <- [2]string{ready, `{"t":"usage","records":[{"id":"u-1"}]}`}
	_, err = a.client(b).SyncUsage(context.Background(), a.us)
	refusedAs(t, err, RefusedMalformed)
	if !a.us.file.missing() {
		t.Error("something was written")
	}
}

func TestServerLimits(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.serve(&Server{Layout: b.ls})
	var open []*tls.Conn
	for range maxPerDevice {
		c, br := b.session(t, a)
		if m, err := readMessage(br); err != nil || m.T != "ready" {
			t.Fatal(m, err)
		}
		open = append(open, c)
	}
	_, err := a.client(b).GetLayout(context.Background())
	refusedAs(t, err, RefusedBusy)
	for _, c := range open {
		_ = c.Close()
	}
	for try := 0; ; try++ { // the server notices the closed connections in its own time
		if _, err := a.client(b).GetLayout(context.Background()); err == nil {
			break
		} else if try == 200 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Programs that speak something else get nothing, and the server goes on.
	c, err := net.Dial("tcp", b.addr)
	must(t, err)
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
	if _, err := a.client(b).GetLayout(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Never on an address of the network.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	must(t, err)
	if (&Server{Key: b.key}).Serve(context.Background(), ln) == nil {
		t.Error("served on every address")
	}
}

func TestManyClientsOneLayout(t *testing.T) {
	ms := newFleet(t, 4)
	b := ms[0]
	b.serve(&Server{Layout: b.ls, Changes: true})
	var wg sync.WaitGroup
	for i, m := range ms[1:] {
		wg.Go(func() {
			for n := range 5 {
				e := Edit{Workspace: "w" + string(rune('a'+i)) + string(rune('0'+n)), Title: "x"}
				for {
					l, err := m.client(b).GetLayout(context.Background())
					if err != nil {
						t.Error(err)
						return
					}
					next, _ := e.Apply(l)
					if _, err = m.client(b).PutLayout(context.Background(), l.Tag(), next); err == nil {
						break
					} else if Word(err) != RefusedConflict {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	l, err := b.ls.Load()
	must(t, err)
	if len(l.Workspaces) != 15 {
		t.Errorf("%d workspaces, want 15", len(l.Workspaces))
	}
}
