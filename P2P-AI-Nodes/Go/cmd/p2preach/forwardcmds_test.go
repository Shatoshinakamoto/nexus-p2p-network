package main

// forwardcmds_test.go: the SHP-N15 port-forward commands end to end on loopback (relay, serve with the port-forward
// service, forward, forwards list/close; a tiny HTTP server stands in for the remote dev server), the refusals a
// person can meet, and the fail-closed argument checks (docs/features/reach-port-forward.md).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// lockedBuf is a buffer safe for the commands' goroutines: in these in-process tests the global logger of one
// command and the direct writes of another can share a stderr buffer.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// runLocked is runArgs with buffers that are safe to share with other running commands.
func runLocked(args ...string) (int, string, string) {
	var out, errb lockedBuf
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// fetch gets path from the local end of a forward.
func fetch(port int, path string) (string, error) {
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := cl.Get("http://127.0.0.1:" + strconv.Itoa(port) + path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return string(b), err
}

func TestPortForwardCommandsEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the admin socket's directory check uses POSIX modes")
	}
	dir, err := os.MkdirTemp("", "pfcmd") // short: a Unix socket path is limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cert, key := writeCert(t, dir)
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	devFile, devPub := writeSeed(t, dir, "dev-key")
	strangerFile, _ := writeSeed(t, dir, "stranger-key")
	keysFile := filepath.Join(dir, "forward-keys")
	_ = os.WriteFile(keysFile, []byte("# devices that may open forwards\n"+base64.StdEncoding.EncodeToString(devPub)+"\n"), 0o600)
	sock := filepath.Join(dir, "fwd.sock")

	// The "remote dev server", and a second local service the operator did NOT list.
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "dev server says hi "+r.URL.Path)
	}))
	defer devSrv.Close()
	secret := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "not for forwarding")
	}))
	defer secret.Close()
	devPort := devSrv.Listener.Addr().(*net.TCPAddr).Port
	secretPort := secret.Listener.Addr().(*net.TCPAddr).Port

	rp, lp, lp2 := freePort(t), freePort(t), freePort(t)
	relayURL := "https://127.0.0.1:" + strconv.Itoa(rp) + "/"
	id := reach.GatewayIDOf(gwPub)
	to := reach.RelayName(id) + ":" + strconv.Itoa(reach.DefaultPortForwardService)
	serverKey := base64.StdEncoding.EncodeToString(gwPub)
	go runLocked("relay", "--listen", "127.0.0.1:"+strconv.Itoa(rp), "--name", "127.0.0.1", "--cert", cert, "--key", key)
	time.Sleep(200 * time.Millisecond)
	// No --forward at all: the port-forward service is the only thing this agent offers.
	go runLocked("serve", "--relay", relayURL, "--key-file", gwFile, "--ca", cert, "--allow-private-relay", "--punch=false",
		"--port-forward-ports", strconv.Itoa(devPort), "--port-forward-keys", keysFile, "--port-forward-admin", sock)
	common := []string{"--relay", relayURL, "--to", to, "--ca", cert, "--allow-private-relay", "--punch=false", "--server-key", serverKey}
	forward := func(extra ...string) []string { return append(append([]string{"forward"}, common...), extra...) }

	fwdDone := make(chan int, 1)
	go func() {
		// The serving agent may still be registering: try until the forward opens (a refusal or a failure ends it).
		for i := 0; i < 50; i++ {
			code, _, errText := runLocked(forward("--remote-port", strconv.Itoa(devPort), "--device-key-file", devFile,
				"--listen", "127.0.0.1:"+strconv.Itoa(lp))...)
			if strings.Contains(errText, " open: ") || !strings.Contains(errText, "forward failed") {
				fwdDone <- code
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		fwdDone <- -1
	}()
	deadline := time.Now().Add(15 * time.Second)
	for {
		body, err := fetch(lp, "/index")
		if err == nil && body == "dev server says hi /index" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no fetch through the forward: %q %v", body, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Listed with who opened it and when.
	code, out, errText := runLocked("forwards", "list", "--admin", sock, "--json")
	var list []reach.PortForwardInfo
	if code != 0 || json.Unmarshal([]byte(out), &list) != nil || len(list) != 1 {
		t.Fatalf("forwards list --json: %d %q %q", code, out, errText)
	}
	f := list[0]
	if f.KeyID != reach.GatewayIDOf(devPub) || f.Port != devPort || time.Since(f.Opened) > time.Minute || f.Opened.IsZero() {
		t.Fatalf("listing: %+v", f)
	}
	// SHP-N3: with which key exchange, in the table and in the JSON.
	if f.KeyExchange != reach.KeyExchangeHybrid || !strings.Contains(out, `"key_exchange": "post-quantum hybrid"`) {
		t.Fatalf("key exchange in the listing: %+v", f)
	}
	if code, out, _ := runLocked("forwards", "list", "--admin", sock); code != 0 || !strings.Contains(out, f.ID) ||
		!strings.Contains(out, f.KeyID) || !strings.Contains(out, strconv.Itoa(devPort)) ||
		!strings.Contains(out, "KEY EXCHANGE") || !strings.Contains(out, "post-quantum hybrid") {
		t.Fatalf("forwards list: %d %q", code, out)
	}

	// Refusals, each with its fixed word and a plain sentence.
	for name, c := range map[string]struct {
		args []string
		word string
	}{
		"a port the operator did not list": {forward("--remote-port", strconv.Itoa(secretPort), "--device-key-file", devFile,
			"--listen", "127.0.0.1:"+strconv.Itoa(lp2)), "port_not_allowed"},
		"a key that is not on the list": {forward("--remote-port", strconv.Itoa(devPort), "--device-key-file", strangerFile,
			"--listen", "127.0.0.1:"+strconv.Itoa(lp2)), "unknown_key"},
	} {
		done := make(chan [2]string, 1)
		go func() { code, _, e := runLocked(c.args...); done <- [2]string{strconv.Itoa(code), e} }()
		select {
		case r := <-done:
			if r[0] != "1" || !strings.Contains(r[1], "forward refused ("+c.word+"): ") {
				t.Fatalf("%s: exit %s, %q", name, r[0], r[1])
			}
			if strings.Contains(r[1], "not for forwarding") {
				t.Fatalf("%s: the unlisted service was reached", name)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("%s: not refused", name)
		}
	}

	// Close it from the serving side: the device's command ends and its listener is gone.
	if code, _, e := runLocked("forwards", "close", "--admin", sock, strings.Repeat("0", 32)); code != 1 || !strings.Contains(e, "no such forward") {
		t.Fatalf("close of an unknown forward: %d %q", code, e)
	}
	if code, out, e := runLocked("forwards", "close", "--admin", sock, f.ID); code != 0 || strings.TrimSpace(out) != "closed" {
		t.Fatalf("forwards close: %d %q %q", code, out, e)
	}
	select {
	case code := <-fwdDone:
		if code != 1 {
			t.Fatalf("forward exit code after the serving side closed it: %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the forward command kept running after the serving side closed the forward")
	}
	if _, err := fetch(lp, "/again"); err == nil {
		t.Fatal("the local listener still answers after the close")
	}
	if code, out, _ := runLocked("forwards", "list", "--admin", sock); code != 0 || !strings.Contains(out, "no open forwards") {
		t.Fatalf("list after close: %d %q", code, out)
	}
}

func TestPortForwardArgumentsFailClosed(t *testing.T) {
	dir := t.TempDir()
	gwFile, gwPub := writeSeed(t, dir, "gw-key")
	devFile, devPub := writeSeed(t, dir, "dev-key")
	keysFile := filepath.Join(dir, "keys")
	_ = os.WriteFile(keysFile, []byte(base64.StdEncoding.EncodeToString(devPub)+"\n"), 0o600)
	badKeys := filepath.Join(dir, "bad-keys")
	_ = os.WriteFile(badKeys, []byte("not a key\n"), 0o600)
	open := filepath.Join(dir, "open")
	_ = os.Mkdir(open, 0o755)
	relayURL := "https://127.0.0.1:1/"
	to := reach.RelayName(reach.GatewayIDOf(gwPub)) + ":4700"
	gwKey := base64.StdEncoding.EncodeToString(gwPub)
	otherKey := base64.StdEncoding.EncodeToString(devPub)

	fwd := func(extra ...string) []string {
		return append([]string{"forward", "--relay", relayURL, "--allow-private-relay", "--to", to}, extra...)
	}
	ok := []string{"--remote-port", "3000", "--device-key-file", devFile, "--server-key", gwKey}
	with := func(extra ...string) []string { return fwd(append(append([]string{}, ok...), extra...)...) }
	for name, args := range map[string][]string{
		"bind all addresses":      with("--listen", "0.0.0.0:3000"),
		"bind all IPv6 addresses": with("--listen", "[::]:3000"),
		"bind a LAN address":      with("--listen", "192.168.1.20:3000"),
		"bind a host name":        with("--listen", "localhost:3000"),
		"bind without a host":     with("--listen", ":3000"),
		"no server key":           fwd("--remote-port", "3000", "--device-key-file", devFile),
		"server key of another":   fwd("--remote-port", "3000", "--device-key-file", devFile, "--server-key", otherKey),
		"server key not a key":    fwd("--remote-port", "3000", "--device-key-file", devFile, "--server-key", "AAAA"),
		"no device key":           fwd("--remote-port", "3000", "--server-key", gwKey),
		"device key missing file": fwd("--remote-port", "3000", "--server-key", gwKey, "--device-key-file", filepath.Join(dir, "nope")),
		"no remote port":          fwd("--device-key-file", devFile, "--server-key", gwKey),
		"remote port 0":           fwd("--remote-port", "0", "--device-key-file", devFile, "--server-key", gwKey),
		"remote port too big":     fwd("--remote-port", "65536", "--device-key-file", devFile, "--server-key", gwKey),
		"remote host instead":     fwd("--remote-port", "10.0.0.5:22", "--device-key-file", devFile, "--server-key", gwKey),
		"idle too short":          with("--idle", "1s"),
		"extra argument":          with("extra"),
		"not a relay name":        {"forward", "--relay", relayURL, "--allow-private-relay", "--to", "example.org:4700", "--remote-port", "3000", "--device-key-file", devFile, "--server-key", gwKey},
	} {
		if code := runArgsBounded(t, 5*time.Second, args...); code != 2 {
			t.Errorf("forward, %s: exit %d, want 2", name, code)
		}
	}

	srv := func(extra ...string) []string {
		return append([]string{"serve", "--relay", relayURL, "--allow-private-relay", "--key-file", gwFile, "--punch=false"}, extra...)
	}
	for name, args := range map[string][]string{
		"keys without ports":           srv("--forward", "8090=127.0.0.1:8090", "--port-forward-keys", keysFile),
		"admin without ports":          srv("--forward", "8090=127.0.0.1:8090", "--port-forward-admin", filepath.Join(dir, "a.sock")),
		"nothing to serve":             srv(),
		"ports without a key list":     srv("--port-forward-ports", "3000"),
		"a host in the port list":      srv("--port-forward-ports", "10.0.0.5:22", "--port-forward-keys", keysFile),
		"a name in the port list":      srv("--port-forward-ports", "ssh", "--port-forward-keys", keysFile),
		"port 0":                       srv("--port-forward-ports", "0", "--port-forward-keys", keysFile),
		"port listed twice":            srv("--port-forward-ports", "3000,3000", "--port-forward-keys", keysFile),
		"17 ports":                     srv("--port-forward-ports", "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17", "--port-forward-keys", keysFile),
		"bad key list":                 srv("--port-forward-ports", "3000", "--port-forward-keys", badKeys),
		"missing key list":             srv("--port-forward-ports", "3000", "--port-forward-keys", filepath.Join(dir, "nope")),
		"service port is a forward":    srv("--forward", "4700=127.0.0.1:8090", "--port-forward-ports", "3000", "--port-forward-keys", keysFile),
		"service port 0":               srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-service", "0"),
		"too many forwards":            srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-max", "65"),
		"no forwards":                  srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-max", "0"),
		"too many connections":         srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-max-conns", "257"),
		"idle too short":               srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-idle", "5s"),
		"idle too long":                srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-idle", "25h"),
		"admin socket, relative path":  srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-admin", "a.sock"),
		"admin socket, open directory": srv("--port-forward-ports", "3000", "--port-forward-keys", keysFile, "--port-forward-admin", filepath.Join(open, "a.sock")),
	} {
		if runtime.GOOS == "windows" && name == "admin socket, open directory" {
			continue
		}
		if code := runArgsBounded(t, 5*time.Second, args...); code != 2 {
			t.Errorf("serve, %s: exit %d, want 2", name, code)
		}
	}

	for name, args := range map[string][]string{
		"no subcommand":      {"forwards"},
		"unknown subcommand": {"forwards", "open"},
		"list without admin": {"forwards", "list"},
		"list with argument": {"forwards", "list", "--admin", "/nonexistent/s", "x"},
		"close without id":   {"forwards", "close", "--admin", "/nonexistent/s"},
		"close with --json":  {"forwards", "close", "--admin", "/nonexistent/s", "--json", strings.Repeat("0", 32)},
	} {
		if code, _, _ := runArgs(args...); code != 2 {
			t.Errorf("forwards, %s: exit %d, want 2", name, code)
		}
	}
	// A bad id or a socket nobody answers on is a runtime failure with a plain message, not a crash.
	if code, _, e := runArgs("forwards", "close", "--admin", "/nonexistent/s", "../../etc/passwd"); code != 1 || !strings.Contains(e, "32 lowercase hex") {
		t.Errorf("forwards close with a bad id: %d %q", code, e)
	}
	if code, _, e := runArgs("forwards", "list", "--admin", filepath.Join(dir, "nobody.sock")); code != 1 || !strings.Contains(e, "no agent answers") {
		t.Errorf("forwards list without an agent: %d %q", code, e)
	}
}
