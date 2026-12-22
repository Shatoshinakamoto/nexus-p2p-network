package main

// fleetallow_test.go: --dial-allow-fleet (SHP-N1 log as the SHP-N2 list): members may dial, a signed remove ends a live
// session after a reload, an older or foreign log changes nothing, bad flag mixes stop the start.

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// fleetTestLog appends one op signed by k on the head of l.
func fleetTestLog(t *testing.T, l *fleet.Log, k ed25519.PrivateKey, kind string, dev ed25519.PublicKey) {
	t.Helper()
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: hex.EncodeToString(dev), IssuedAt: time.Now().Unix(),
		Prev: "0000000000000000000000000000000000000000000000000000000000000000"}
	if l.Len() > 0 {
		st := l.State()
		o.Seq, o.Prev = st.HeadSeq+1, st.Head
	}
	if _, err := l.Add(fleet.Sign(o, k), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func seedKey(t *testing.T, path string) ed25519.PrivateKey {
	t.Helper()
	k, err := reach.LoadSeedKey(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFleetAllowRemovalEndsLiveSession(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeCert(t, dir)
	gwFile, gwPub := writeSeed(t, dir, "gw")
	laptopFile, laptopPub := writeSeed(t, dir, "laptop")
	gw, laptop := seedKey(t, gwFile), seedKey(t, laptopFile)
	logFile := filepath.Join(dir, "fleet.json")
	l := fleet.New()
	fleetTestLog(t, l, gw, fleet.KindAdd, gwPub)
	fleetTestLog(t, l, gw, fleet.KindAdd, laptopPub)
	save := func(x *fleet.Log) {
		if err := x.SaveFile(logFile); err != nil {
			t.Fatal(err)
		}
	}
	save(l)
	older, _ := os.ReadFile(logFile)
	src, err := newFleetAllow(logFile, l.ID())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := src.load()
	if err != nil || len(keys) != 2 {
		t.Fatalf("load: %d keys, %v", len(keys), err)
	}
	list, _ := reach.NewDialAllowList(keys)

	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	r, err := reach.NewRelay(reach.RelayConfig{Name: "127.0.0.1", TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, DialAllowList: true})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.Serve(ctx, ln) }()
	roots, _ := loadRoots(certFile)
	quiet := func(string, ...any) {}
	go func() {
		_ = reach.RunTunnel(ctx, reach.TunnelConfig{RelayAddr: ln.Addr().String(), RelayName: "127.0.0.1", RootCAs: roots, Key: gw,
			Forward: map[int]string{8090: echo.Addr().String()}, DialAllow: list, Logf: quiet})
	}()
	d := &reach.Dialer{Relays: []reach.RelayEndpoint{{Addr: ln.Addr().String(), Name: "127.0.0.1"}}, RootCAs: roots, DialerKey: laptop, Timeout: 3 * time.Second}
	var c net.Conn
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if c, err = d.DialDevice(ctx, gwPub, 8090); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("a fleet member could not dial: %v", err)
	}
	defer c.Close()
	b := make([]byte, 2)
	_, _ = io.WriteString(c, "hi")
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}

	// The laptop is stolen: a signed remove, then a reload.
	fleetTestLog(t, l, gw, fleet.KindRemove, laptopPub)
	save(l)
	if keys, err = src.load(); err != nil || len(keys) != 1 {
		t.Fatalf("after the remove: %d keys, %v", len(keys), err)
	}
	if err := list.Set(keys); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(b); err == nil {
		t.Fatal("the removed device's session still carries data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the removed device's session stayed open")
	}
	if _, err := d.DialDevice(ctx, gwPub, 8090); err == nil {
		t.Fatal("the removed device dialled again")
	}

	// SECURITY: an older copy of the log cannot bring it back while the agent runs.
	_ = os.WriteFile(logFile, older, 0o600)
	if keys, err = src.load(); err != nil || len(keys) != 1 {
		t.Fatalf("rollback: %d keys, %v", len(keys), err)
	}
	// Another person's valid log, or a broken file, is an error (the caller keeps its list).
	other := fleet.New()
	fleetTestLog(t, other, laptop, fleet.KindAdd, laptopPub)
	save(other)
	if _, err = src.load(); err == nil {
		t.Fatal("another fleet's log was accepted")
	}
	_ = os.WriteFile(logFile, older[:len(older)/2], 0o600)
	if _, err = src.load(); err == nil {
		t.Fatal("half a log was accepted")
	}
}

func TestFleetAllowArguments(t *testing.T) {
	dir := t.TempDir()
	gwFile, gwPub := writeSeed(t, dir, "gw")
	l := fleet.New()
	fleetTestLog(t, l, seedKey(t, gwFile), fleet.KindAdd, gwPub)
	logFile := filepath.Join(dir, "fleet.json")
	if err := l.SaveFile(logFile); err != nil {
		t.Fatal(err)
	}
	base := []string{"serve", "--relay", "https://r.example.org/", "--key-file", gwFile, "--forward", "1=a:1"}
	wrong := "ff" + l.ID()[2:]
	if wrong == l.ID() {
		wrong = "00" + l.ID()[2:]
	}
	for name, extra := range map[string][]string{
		"no id":        {"--dial-allow-fleet", logFile},
		"no log":       {"--dial-allow-fleet-id", l.ID()},
		"bad id":       {"--dial-allow-fleet", logFile, "--dial-allow-fleet-id", "abc"},
		"other fleet":  {"--dial-allow-fleet", logFile, "--dial-allow-fleet-id", wrong},
		"missing file": {"--dial-allow-fleet", logFile + ".none", "--dial-allow-fleet-id", l.ID()},
		"two lists":    {"--dial-allow-fleet", logFile, "--dial-allow-fleet-id", l.ID(), "--dial-allow", logFile},
		"rendezvous":   {"--dial-allow-fleet", logFile, "--dial-allow-fleet-id", l.ID(), "--rendezvous", "https://h.example.org/"},
	} {
		if code := runArgsBounded(t, 15*time.Second, append(append([]string{}, base...), extra...)...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}
