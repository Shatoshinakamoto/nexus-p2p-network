package main

// relaylistcmds_test.go: the SHP-N4 `relays` commands and the --relays-* flags of serve and dial, end to end on
// loopback (docs/features/relay-directory.md), plus their fail-closed argument checks.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// writeDraft writes an unsigned list.
func writeDraft(t *testing.T, path string, relays ...reach.ListedRelay) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"relays": relays})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRelaysCommandsSignShowAndUse(t *testing.T) {
	dir := t.TempDir()
	p := func(n string) string { return filepath.Join(dir, n) }
	code, out, _ := runArgs("relays", "keygen", "--out", p("pub-key"))
	publisher := strings.TrimSpace(out)
	if code != 0 || len(publisher) != 44 {
		t.Fatalf("keygen: %d %q", code, out)
	}
	if st, _ := os.Stat(p("pub-key")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}
	seed, _ := os.ReadFile(p("pub-key"))
	if code, _, _ := runArgs("relays", "keygen", "--out", p("pub-key")); code != 1 {
		t.Error("keygen reused an existing key file")
	}

	// Two relays with one self-made certificate each; the second one of the list is not running.
	certDir1, certDir2 := p("c1"), p("c2")
	_ = os.Mkdir(certDir1, 0o700)
	_ = os.Mkdir(certDir2, 0o700)
	cert1, key1 := writeCert(t, certDir1)
	cert2, _ := writeCert(t, certDir2)
	pin := func(cert string) string {
		code, out, _ := runArgs("relays", "pin", "--cert", cert)
		if code != 0 {
			t.Fatal("relays pin failed")
		}
		return strings.TrimSpace(out)
	}
	rp, deadPort, dp, op := freePort(t), freePort(t), freePort(t), freePort(t)
	live := reach.ListedRelay{Name: "relay-1.test", Address: "127.0.0.1:" + strconv.Itoa(rp), SPKI: pin(cert1)}
	dead := reach.ListedRelay{Name: "relay-2.test", Address: "127.0.0.1:" + strconv.Itoa(deadPort), SPKI: pin(cert2)}
	writeDraft(t, p("draft"), dead, live)
	sign := func(extra ...string) (int, string, string) {
		return runArgs(append([]string{"relays", "sign", "--key-file", p("pub-key"), "--in", p("draft"), "--out", p("relays.json")}, extra...)...)
	}
	if code, _, _ := sign("--version", "1"); code != 1 {
		t.Error("loopback relays signed without --allow-private-relay")
	}
	if code, _, _ := sign("--allow-private-relay"); code != 2 {
		t.Error("a first list without --version was signed")
	}
	if code, out, errOut := sign("--version", "1", "--allow-private-relay"); code != 0 || strings.Contains(out+errOut, strings.TrimSpace(string(seed))) {
		t.Fatalf("sign: %d %s %s", code, out, errOut)
	}
	v1, _ := os.ReadFile(p("relays.json"))
	if code, out, _ := sign("--allow-private-relay"); code != 0 || !strings.Contains(out, "version 2 ") {
		t.Fatalf("second list: %d %s", code, out)
	}
	if code, _, _ := sign("--version", "2", "--allow-private-relay"); code != 1 {
		t.Error("signed the same version again")
	}
	show := func(args ...string) (int, string) {
		code, out, errOut := runArgs(append([]string{"relays", "show", "--file", p("relays.json"), "--allow-private-relay"}, args...)...)
		return code, out + errOut
	}
	if code, out := show("--publisher", publisher); code != 0 || !strings.Contains(out, "version 2") || !strings.Contains(out, "relay-1.test 127.0.0.1:") {
		t.Fatalf("show: %d %s", code, out)
	}
	_, otherPub := writeSeed(t, dir, "other-publisher")
	if code, _ := show("--publisher", base64.StdEncoding.EncodeToString(otherPub)); code != 1 {
		t.Error("show accepted a list of another publisher")
	}

	// serve on every relay of the list, dial with a device key through whichever works.
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	devFile, devPub := writeSeed(t, dir, "dev-key")
	otherFile, _ := writeSeed(t, dir, "other-key")
	_ = os.WriteFile(p("allow"), []byte(base64.StdEncoding.EncodeToString(devPub)+"\n"), 0o600)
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
	list := []string{"--relays-file", p("relays.json"), "--relays-key", publisher, "--allow-private-relay"}
	go runArgs("relay", "--listen", live.Address, "--name", live.Name, "--cert", cert1, "--key", key1, "--dial-allow-list", "on")
	time.Sleep(200 * time.Millisecond)
	go runArgs(append([]string{"serve", "--key-file", gwFile, "--forward", "8090=" + echo.Addr().String(), "--dial-allow", p("allow")}, list...)...)
	to := []string{"--to", reach.RelayName(reach.GatewayIDOf(gwPub)) + ":8090", "--to-key", base64.StdEncoding.EncodeToString(gwPub)}
	dial := func(port int, key string) {
		go runArgs(append(append([]string{"dial", "--listen", "127.0.0.1:" + strconv.Itoa(port), "--dialer-key-file", key, "--relays-seen", p("dial.seen")}, to...), list...)...)
	}
	dial(dp, devFile)
	dial(op, otherFile)
	ok := false
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && !ok; time.Sleep(150 * time.Millisecond) {
		ok = echoThrough(dp)
	}
	if !ok {
		t.Fatal("no echo through the signed list")
	}
	if echoThrough(op) {
		t.Error("an unlisted device reached the node")
	}
	// SECURITY: an older list is refused at the next start (CWE-294), by serve and by show --seen.
	_ = os.WriteFile(p("relays.json"), v1, 0o600)
	if code := runArgsBounded(t, 15*time.Second, append([]string{"serve", "--key-file", gwFile, "--forward", "1=a:1"}, list...)...); code != 2 {
		t.Errorf("serve with an older list: exit %d, want 2", code)
	}
	if code, out := show("--publisher", publisher, "--seen", p("relays.json.seen")); code != 1 || !strings.Contains(out, "older") {
		t.Errorf("show of an older list: %d %s", code, out)
	}
}

func TestRelayListArguments(t *testing.T) {
	dir := t.TempDir()
	key, pub := writeSeed(t, dir, "k")
	list, draft, bad := filepath.Join(dir, "relays.json"), filepath.Join(dir, "draft"), filepath.Join(dir, "bad.json")
	writeDraft(t, draft, reach.ListedRelay{Name: "r.example.org", Address: "r.example.org:443", SPKI: strings.Repeat("ab", 32)})
	if code, _, e := runArgs("relays", "sign", "--key-file", key, "--in", draft, "--out", list, "--version", "7"); code != 0 {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(list)
	_ = os.WriteFile(bad, []byte(strings.Replace(string(b), "r.example.org:443", "evil.example.org:443", 1)), 0o600)
	pk := base64.StdEncoding.EncodeToString(pub)
	serve := []string{"serve", "--key-file", key, "--forward", "1=a:1"}
	dial := []string{"dial", "--to", reach.RelayName(reach.GatewayIDOf(pub)) + ":1"}
	for name, args := range map[string][]string{
		"serve: no publisher":      append(serve, "--relays-file", list),
		"serve: key alone":         append(serve, "--relays-key", pk),
		"serve: seen alone":        append(serve, "--relay", "https://r.example.org/", "--relays-seen", list),
		"serve: with --relay":      append(serve, "--relays-file", list, "--relays-key", pk, "--relay", "https://r.example.org/"),
		"serve: with --ca":         append(serve, "--relays-file", list, "--relays-key", pk, "--ca", list),
		"serve: with --rendezvous": append(serve, "--relays-file", list, "--relays-key", pk, "--rendezvous", "https://h.example.org/"),
		"serve: tampered":          append(serve, "--relays-file", bad, "--relays-key", pk),
		"serve: missing":           append(serve, "--relays-file", list+".none", "--relays-key", pk),
		"serve: bad publisher":     append(serve, "--relays-file", list, "--relays-key", "x"),
		"dial: with --relay":       append(dial, "--relays-file", list, "--relays-key", pk, "--relay", "https://r.example.org/"),
		"dial: tampered":           append(dial, "--relays-file", bad, "--relays-key", pk),
		"dial: unknown relay":      append(dial, "--relays-file", list, "--relays-key", pk, "--to-relays", "other.example.org"),
		"dial: names, no list":     append(dial, "--relay", "https://r.example.org/", "--to-relays", "r.example.org"),
		"relays":                   {"relays"},
		"relays: unknown":          {"relays", "publish"},
		"sign: valid too long":     {"relays", "sign", "--key-file", key, "--in", draft, "--out", list, "--valid", "9000h"},
	} {
		if code := runArgsBounded(t, 15*time.Second, append([]string{}, args...)...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	// sign never replaces another publisher's list, or a file that is not a list.
	other, _ := writeSeed(t, dir, "k2")
	for _, out := range []string{list, draft} {
		if code, _, _ := runArgs("relays", "sign", "--key-file", other, "--in", draft, "--out", out, "--version", "9"); code != 1 {
			t.Errorf("sign replaced %s", filepath.Base(out))
		}
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(key, 0o644)
		if code, _, _ := runArgs("relays", "sign", "--key-file", key, "--in", draft, "--out", list); code != 2 {
			t.Error("a key file that others can read was used")
		}
	}
}
