package main

// postquantum_test.go: --require-post-quantum of serve, dial and forward (plan row SHP-N3), end to end on loopback:
// a real relay, serve and dial, a TLS gateway behind serve, and three programs in front of dial (one with a post-
// quantum key exchange, one with X25519 alone, one without TLS). The inner checks are tested in internal/reach.

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// waitText waits until the shared log holds want.
func waitText(t *testing.T, log *lockedBuf, want string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(log.String(), want) {
			return
		}
	}
	t.Fatalf("no %q in the log:\n%s", want, log.String())
}

func TestRequirePostQuantumEndToEnd(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := os.ReadFile(cert)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemBytes)

	// The gateway: a TLS echo server that counts the connections on which anything arrived.
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	go func() {
		for {
			c, err := raw.Accept()
			if err != nil {
				return
			}
			go func() {
				s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
				defer s.Close()
				_, _ = io.Copy(s, s)
			}()
		}
	}()
	program := func(port int, groups ...tls.CurveID) (string, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(port),
			&tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12, CurvePreferences: groups})
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, "hello gateway"); err != nil {
			return "", err
		}
		b := make([]byte, 13)
		_, err = io.ReadFull(c, b)
		return string(b), err
	}

	for _, tc := range []struct{ name, dial, serve string }{{"off", "off", "off"}, {"dial requires", "on", "off"}, {"serve requires", "off", "on"}} {
		t.Run(tc.name, func(t *testing.T) {
			keyFile, pub := writeSeed(t, dir, "key-"+strings.ReplaceAll(tc.name, " ", "-"))
			id := reach.GatewayIDOf(pub)
			rp, dp := freePort(t), freePort(t)
			relayURL := "https://127.0.0.1:" + strconv.Itoa(rp) + "/"
			// The commands share the process's logger, so they share one buffer for their messages too.
			logs := &lockedBuf{}
			start := func(args ...string) { go run(args, io.Discard, logs) }
			start("relay", "--listen", "127.0.0.1:"+strconv.Itoa(rp), "--name", "127.0.0.1", "--cert", cert, "--key", key)
			time.Sleep(200 * time.Millisecond)
			start("serve", "--relay", relayURL, "--key-file", keyFile, "--forward", "8090="+raw.Addr().String(), "--ca", cert,
				"--allow-private-relay", "--punch=false", "--require-post-quantum", tc.serve)
			start("dial", "--relay", relayURL, "--to", reach.RelayName(id)+":8090", "--listen", "127.0.0.1:"+strconv.Itoa(dp), "--ca", cert,
				"--allow-private-relay", "--punch=false", "--require-post-quantum="+tc.dial)
			var got string
			var err error
			for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				if got, err = program(dp); err == nil {
					break
				}
			}
			if err != nil || got != "hello gateway" {
				t.Fatalf("a program with the hybrid: %q %v\n%s", got, err, logs.String())
			}
			waitText(t, logs, "gateway="+id+` net=wan key_exchange="post-quantum hybrid"`) // dial's line
			waitText(t, logs, "reach tunnel kind=connect port=8090 outcome=ok")            // serve's line

			got, err = program(dp, tls.X25519)
			if tc.name == "off" {
				if err != nil || got != "hello gateway" {
					t.Fatalf("a classical program with the switch off: %q %v", got, err)
				}
				waitText(t, logs, `net=wan key_exchange="classical"`)
				if strings.Contains(logs.String(), "are refused") {
					t.Error("the log says that the switch is on")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "insufficient security level") {
				t.Fatalf("a classical program with the switch on: %q %v", got, err)
			}
			waitText(t, logs, "sessions without a post-quantum key exchange are refused (--require-post-quantum on)")
			if tc.dial == "on" {
				waitText(t, logs, `p2preach dial outcome=failed err="reach: refused: this side requires a post-quantum key exchange`)
				waitText(t, logs, "reach tunnel kind=connect port=8090 outcome=refused:post_quantum_required by=dialer")
			} else {
				waitText(t, logs, `p2preach dial outcome=failed err="reach: refused by the other side`)
				waitText(t, logs, "reach tunnel kind=connect port=8090 outcome=refused:post_quantum_required bytes_in=")
			}
			// SECURITY: a program without TLS gets nothing through (CWE-319).
			c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(dp), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(c, "hello in the clear")
			if b, _ := io.ReadAll(c); len(b) != 0 {
				t.Errorf("a program without TLS was answered: %q", b)
			}
		})
	}
}

// SECURITY: a value that is not exactly on or off ends the command, so a typo never leaves the check off (NIST CM-6).
func TestRequirePostQuantumArguments(t *testing.T) {
	dir := t.TempDir()
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	to := reach.RelayName(reach.GatewayIDOf(gwPub)) + ":8090"
	for _, bad := range []string{"--require-post-quantum=yes", "--require-post-quantum=ON", "--require-post-quantum=true", "--require-post-quantum=",
		"--require-post-quantum"} {
		for name, args := range map[string][]string{
			"serve":   {"serve", "--relay", "https://127.0.0.1:1/", "--allow-private-relay", "--key-file", gwFile, "--forward", "8090=127.0.0.1:1", bad},
			"dial":    {"dial", "--relay", "https://127.0.0.1:1/", "--allow-private-relay", "--to", to, bad},
			"forward": {"forward", "--relay", "https://127.0.0.1:1/", "--allow-private-relay", "--to", to, "--remote-port", "3000", bad},
		} {
			if code := runArgsBounded(t, 5*time.Second, args...); code != 2 {
				t.Errorf("%s %s: exit %d, want 2", name, bad, code)
			}
		}
	}
	// The help text names the switch and its default.
	_, _, help := runLocked("serve", "--help")
	if !strings.Contains(help, "-require-post-quantum") || !strings.Contains(help, "on or off") {
		t.Errorf("help: %q", help)
	}
	if s := (*requirePQFlag)(nil).String(); s != "off" {
		t.Errorf("default shown as %q", s)
	}
}
