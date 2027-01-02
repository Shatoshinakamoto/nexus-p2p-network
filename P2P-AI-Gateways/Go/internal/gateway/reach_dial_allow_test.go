package gateway

// reach_dial_allow_test.go: SHP-N2 in the gateway. Gateway A offers a volunteer relay in dial allow-list mode; gateway
// B's in-process agent registers there with a device list; a listed device reaches B, an unlisted one and an anonymous
// dialer hear the same as for an absent gateway, and removing a line from the file ends the live session. Also: an agent
// with a list never registers at an open relay, and every path around the list stops the start.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/reachagent"
)

// startAllowRelay runs gateway A's relay with the given dial allow-list switch and returns its endpoint and URL.
func startAllowRelay(t *testing.T, mode string) (reachagent.RelayEndpoint, string) {
	t.Helper()
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	a := DefaultConfig()
	a.ReachRelayOffer, a.ReachRelayName, a.ReachRelayListen = "on", "127.0.0.1", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	a.ReachRelayStateDir, a.ReachServeAllowPrivate, a.ReachRelaySTUN = filepath.Join(t.TempDir(), "relay"), "on", "off"
	a.ReachRelayDialAllowList = mode
	ga := &Gateway{Cfg: a, stop: make(chan struct{})}
	url, err := ga.startRelayOffer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(ga.stop) })
	ep, err := reachagent.ParseRelayURL(url, true)
	if err != nil {
		t.Fatal(err)
	}
	return ep, url
}

func keyLine(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)) + "\n"
}

func TestReachDialAllowListThroughVolunteerRelay(t *testing.T) {
	ep, url := startAllowRelay(t, "on")
	// B's node port: an echo server stands in for the TLS listener (the relay never looks inside the stream).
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
	dir := t.TempDir()
	_, bKey, _ := ed25519.GenerateKey(rand.Reader)
	_, laptop, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	keyFile, allowFile := filepath.Join(dir, "discovery.key"), filepath.Join(dir, "dial-allow")
	_ = os.WriteFile(keyFile, []byte(hex.EncodeToString(bKey.Seed())), 0o600)
	_ = os.WriteFile(allowFile, []byte("# laptop\n"+keyLine(laptop)), 0o600)
	b := DefaultConfig()
	b.TLSCert, b.TLSKey, b.DiscoveryKeyFile, b.NodeListen = "cert.pem", "key.pem", keyFile, echo.Addr().String()
	b.ReachServe, b.ReachServeRelay, b.ReachServeAllowPrivate, b.ReachServeDialAllowFile = "on", url, "on", allowFile
	s, err := validReachServeConfig(&b)
	if err != nil || s.tun.Punch || s.tun.DialAllow.Len() != 1 {
		t.Fatalf("settings: %+v %v", s, err)
	}
	// The agent as startReachServe runs it, with a short file poll.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := s.tun
	cfg.Key, cfg.Logf = bKey, func(string, ...any) {}
	go func() { _ = reachagent.RunTunnel(ctx, cfg) }()
	go watchDialAllow(ctx, allowFile, cfg.DialAllow, 20*time.Millisecond)

	bPub, port := bKey.Public().(ed25519.PublicKey), echo.Addr().(*net.TCPAddr).Port
	dialer := func(k ed25519.PrivateKey) *reachagent.Dialer {
		return &reachagent.Dialer{Relays: []reachagent.RelayEndpoint{ep}, DialerKey: k, Timeout: 3 * time.Second}
	}
	var c net.Conn
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if c, err = dialer(laptop).DialDevice(ctx, bPub, port); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("the listed device could not reach the gateway: %v", err)
	}
	defer c.Close()
	buf := make([]byte, 2)
	_, _ = io.WriteString(c, "hi")
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	// Unlisted device: the same answer as for a gateway that is not there.
	if _, err := dialer(stranger).DialDevice(ctx, bPub, port); !errors.Is(err, reachagent.ErrOffline) {
		t.Fatalf("unlisted device: %v", err)
	}
	absent, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := dialer(laptop).DialDevice(ctx, absent, port); !errors.Is(err, reachagent.ErrOffline) {
		t.Fatalf("absent gateway: %v", err)
	}
	if _, err := dialer(nil).DialContext(ctx, net.JoinHostPort(reachagent.RelayName(reachagent.GatewayIDOf(bPub)), strconv.Itoa(port))); err == nil {
		t.Fatal("an anonymous dial got around the list")
	}
	// A file that does not parse changes nothing: the session stays.
	// Put in place in one step: a plain write empties the file first, and a poll that lands there reads an
	// empty list, which ends the session (fail closed, and not what this step tests).
	bad := filepath.Join(dir, "dial-allow.new")
	_ = os.WriteFile(bad, []byte("not a key\n"), 0o600)
	if err := os.Rename(bad, allowFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	_, _ = io.WriteString(c, "ok")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || cfg.DialAllow.Len() != 1 {
		t.Fatalf("a bad file changed the list: %v", err)
	}
	// Removing the device ends its live session and its access.
	_ = os.WriteFile(allowFile, []byte("# nobody\n"), 0o600)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(buf)
	if ne, isNet := err.(net.Error); err == nil || (isNet && ne.Timeout()) {
		t.Fatalf("the removed device's session stayed open: %v", err)
	}
	if _, err := dialer(laptop).DialDevice(ctx, bPub, port); !errors.Is(err, reachagent.ErrOffline) {
		t.Fatalf("removed device: %v", err)
	}
}

// TestReachDialAllowRefusesOpenRelay: a gateway with a list does not register where anybody could dial it.
func TestReachDialAllowRefusesOpenRelay(t *testing.T) {
	ep, _ := startAllowRelay(t, "off")
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	list, err := reachagent.NewDialAllowList(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	registered := make(chan struct{}, 1)
	_ = reachagent.RunTunnel(ctx, reachagent.TunnelConfig{RelayAddr: ep.Addr, RelayName: ep.Name, RelayPin: ep.Pin, Key: key,
		Forward: map[int]string{8090: "127.0.0.1:1"}, DialAllow: list, Logf: func(string, ...any) {},
		OnRegistered: func() { registered <- struct{}{} }})
	if len(registered) != 0 {
		t.Fatal("registered at a relay that does not enforce the list")
	}
}

func TestReachDialAllowConfig(t *testing.T) {
	dir := t.TempDir()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	good, bad := filepath.Join(dir, "good"), filepath.Join(dir, "bad")
	_ = os.WriteFile(good, []byte(keyLine(k)), 0o600)
	_ = os.WriteFile(bad, []byte("nope\n"), 0o600)
	for name, tc := range map[string]struct {
		mod func(c *Config)
		ok  bool
	}{
		"list":             {func(c *Config) {}, true},
		"punch off":        {func(c *Config) { c.ReachServePunch = "off" }, true},
		"punch on":         {func(c *Config) { c.ReachServePunch = "on" }, false},
		"punch tcp":        {func(c *Config) { c.ReachServePunchTCP = "on" }, false},
		"portmap":          {func(c *Config) { c.ReachServePortMap = "auto" }, false},
		"turn peers":       {func(c *Config) { c.ReachServeTURNPeers = "on" }, false},
		"turn":             {func(c *Config) { c.ReachServeTURN = "turn:turn.example.org" }, false},
		"rendezvous":       {func(c *Config) { c.ReachServeRendezvous = []string{"https://rv.example.org"} }, false},
		"no relay":         {func(c *Config) { c.ReachServeRelay = "" }, false},
		"missing file":     {func(c *Config) { c.ReachServeDialAllowFile = filepath.Join(dir, "none") }, false},
		"malformed file":   {func(c *Config) { c.ReachServeDialAllowFile = bad }, false},
		"off is untouched": {func(c *Config) { c.ReachServe, c.ReachServeDialAllowFile = "off", bad }, true},
	} {
		c := rsBase(t)
		c.ReachServeDialAllowFile = good
		tc.mod(&c)
		if _, err := validReachServeConfig(&c); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
	}
	// The settings reach the config from the environment; a bad switch stops the start.
	env := map[string]string{"GATEWAY_REACH_RELAY_DIAL_ALLOWLIST": "ON", "GATEWAY_REACH_RELAY_MAX_PER_SOURCE": "4",
		"GATEWAY_REACH_RELAY_ROUTE_BYTES_PER_SEC": "100000", "GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE": good}
	c, err := parseEnv(func(k string) string { return env[k] })
	if err != nil || c.ReachRelayDialAllowList != "on" || c.ReachRelayMaxPerSource != 4 || c.ReachRelayRouteBytesPerSec != 100000 ||
		c.ReachServeDialAllowFile != good {
		t.Fatalf("environment: %v %q %d %d", err, c.ReachRelayDialAllowList, c.ReachRelayMaxPerSource, c.ReachRelayRouteBytesPerSec)
	}
	if d := DefaultConfig(); d.ReachRelayDialAllowList != "off" || d.ReachServeDialAllowFile != "" {
		t.Fatal("not off by default")
	}
}
