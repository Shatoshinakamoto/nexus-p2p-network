package main

// relaycmds_allow_test.go: the SHP-N2 dial allow-list flags of relay, serve, dial and keygen end to end on loopback
// (docs/features/relay-dial-allow-list.md), plus their fail-closed argument checks.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// writeSeed writes a fresh owner-only seed file and returns its path and public key.
func writeSeed(t *testing.T, dir, name string) (string, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// echoThrough connects to the local dial forwarder and reports whether an echo came back.
func echoThrough(port int) bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "allow-listed hello")
	b := make([]byte, 18)
	_, err = io.ReadFull(c, b)
	return err == nil && string(b) == "allow-listed hello"
}

func TestDialAllowCommandsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir)
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	devFile, devPub := writeSeed(t, dir, "dev-key")
	otherFile, _ := writeSeed(t, dir, "other-key")
	allowFile := filepath.Join(dir, "dial-allow")
	_ = os.WriteFile(allowFile, []byte("# my devices\n"+base64.StdEncoding.EncodeToString(devPub)+" # laptop\n"), 0o600)
	id := reach.GatewayIDOf(gwPub)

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
	rp, dp, op := freePort(t), freePort(t), freePort(t)
	relayURL := "https://127.0.0.1:" + strconv.Itoa(rp) + "/"
	// The environment switch turns the mode on (the flag's default), as a container would.
	t.Setenv("P2P_REACH_RELAY_DIAL_ALLOWLIST", "on")
	go runArgs("relay", "--listen", "127.0.0.1:"+strconv.Itoa(rp), "--name", "127.0.0.1", "--cert", cert, "--key", key)
	time.Sleep(200 * time.Millisecond)
	go runArgs("serve", "--relay", relayURL, "--key-file", gwFile, "--forward", "8090="+echo.Addr().String(),
		"--ca", cert, "--allow-private-relay", "--dial-allow", allowFile)
	toKey := base64.StdEncoding.EncodeToString(gwPub)
	go runArgs("dial", "--relay", relayURL, "--to", reach.RelayName(id)+":8090", "--listen", "127.0.0.1:"+strconv.Itoa(dp),
		"--ca", cert, "--allow-private-relay", "--dialer-key-file", devFile, "--to-key", toKey)
	go runArgs("dial", "--relay", relayURL, "--to", reach.RelayName(id)+":8090", "--listen", "127.0.0.1:"+strconv.Itoa(op),
		"--ca", cert, "--allow-private-relay", "--dialer-key-file", otherFile, "--to-key", toKey)
	ok := false
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !ok; time.Sleep(150 * time.Millisecond) {
		ok = echoThrough(dp)
	}
	if !ok {
		t.Fatal("the listed device got no echo through relay, serve and dial")
	}
	// The unlisted device hears offline: its forwarder accepts locally but the stream closes with no echo.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(op), time.Second); err == nil {
			_ = c.Close()
			break
		}
	}
	if echoThrough(op) {
		t.Error("an unlisted device reached the gateway")
	}
}

func TestDialAllowCommandArguments(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir)
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	devFile, _ := writeSeed(t, dir, "dev-key")
	allowFile := filepath.Join(dir, "dial-allow")
	_ = os.WriteFile(allowFile, []byte(base64.StdEncoding.EncodeToString(gwPub)+"\n"), 0o600)
	badAllow := filepath.Join(dir, "bad-allow")
	_ = os.WriteFile(badAllow, []byte("not-a-key\n"), 0o600)
	_, otherPub := writeSeed(t, dir, "other")
	id := reach.GatewayIDOf(gwPub)
	to := reach.RelayName(id) + ":8090"
	toKey := base64.StdEncoding.EncodeToString(gwPub)
	cases := [][]string{
		{"relay", "--name", "r.example.org", "--cert", cert, "--key", key, "--dial-allow-list", "yes"},
		{"relay", "--name", "r.example.org", "--cert", cert, "--key", key, "--max-per-source", "0"},
		{"relay", "--name", "r.example.org", "--cert", cert, "--key", key, "--route-bytes-per-sec", "100"},
		{"serve", "--relay", "https://r.example.org/", "--key-file", gwFile, "--forward", "1=a:1", "--dial-allow", badAllow},
		{"serve", "--relay", "https://r.example.org/", "--key-file", gwFile, "--forward", "1=a:1", "--dial-allow", filepath.Join(dir, "missing")},
		{"serve", "--relay", "https://r.example.org/", "--key-file", gwFile, "--forward", "1=a:1", "--dial-allow", allowFile,
			"--rendezvous", "https://h.example.org/"},
		{"serve", "--relay", "https://r.example.org/", "--key-file", gwFile, "--forward", "1=a:1", "--dial-allow", allowFile, "--punch-tcp"},
		{"serve", "--rendezvous", "https://h.example.org/", "--stun", "s.example.org:3478", "--key-file", gwFile, "--forward", "1=a:1",
			"--dial-allow", allowFile}, // no relay
		{"dial", "--relay", "https://r.example.org/", "--to", to, "--dialer-key-file", devFile},                  // no --to-key
		{"dial", "--relay", "https://r.example.org/", "--to", to, "--to-key", toKey},                             // no key file
		{"dial", "--relay", "https://r.example.org/", "--to", to, "--dialer-key-file", devFile, "--to-key", "x"}, // bad key
		{"dial", "--relay", "https://r.example.org/", "--to", to, "--dialer-key-file", devFile,
			"--to-key", base64.StdEncoding.EncodeToString(otherPub)}, // key does not match --to
		{"dial", "--relay", "https://r.example.org/", "--to", to, "--dialer-key-file", devFile, "--to-key", toKey, "--turn-borrow"},
	}
	for _, args := range cases {
		if code := runArgsBounded(t, 15*time.Second, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	// keygen --public-key prints the device's key as a third line, ready for a --dial-allow file.
	p := filepath.Join(dir, "new-key")
	code, out, _ := runArgs("keygen", "--out", p, "--public-key")
	lines := strings.Fields(out)
	if code != 0 || len(lines) != 3 {
		t.Fatalf("keygen --public-key: %d %q", code, out)
	}
	if _, err := reach.ParseDialAllowKeys(lines[2]); err != nil {
		t.Errorf("printed key does not parse: %v", err)
	}
}
