package reach

// pyinterop_test.go: interop of the Go gateway agent (relay, punch answer, QUIC server) with the Python node's own
// dialer (P2P-AI-Nodes/Python/p2pnode/reach.py and reach_quic.py, ADR-026 phase 2b). Skipped unless P2P_PY_DIALER
// names a Python interpreter that has the node's requirements and aioquic installed, for example
//
//	P2P_PY_DIALER=/path/to/venv/bin/python go test -run TestPythonDialer ./internal/reach/
//
// What it proves: the Python side speaks the relay DIAL path, the PUNCH offer, the signed answer check, QUIC with the
// gateway's self-signed Ed25519 certificate and the 2-byte stream header exactly as the Go agent expects, and the Go
// agent's logs show the punched streams. On loopback, AllowLoopback stands in for two NATs (as in punch_test.go).
// SHP-N3: which key exchange the Python node gets, on both of its paths. Only the Go end can say it: neither Python's
// ssl module nor aioquic's connection reports the group (docs/features/reach-post-quantum.md, "The Python node").
// Security: only test keys and certificates in a temporary folder; no address is printed by either side (CWE-532).

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPythonDialerInterop(t *testing.T) {
	py := os.Getenv("P2P_PY_DIALER")
	if py == "" {
		t.Skip("set P2P_PY_DIALER to a Python with the node requirements and aioquic")
	}
	h, _ := punchHarness(t, true)
	dir := t.TempDir()
	ca := filepath.Join(dir, "relay.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.leaf.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	helper, err := filepath.Abs("../../../Python/tests/reach_interop_helper.py")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", helper, h.relayAddr, testRelayName, ca, h.id, strconv.Itoa(h.echoPort))
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	done := make(chan struct{})
	var out []byte
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("the Python dialer did not finish:\n%s", out)
	}
	if err != nil {
		t.Fatalf("Python dialer failed: %v\n%s\nagent and relay log:\n%s", err, out, h.logs.all())
	}
	if !strings.Contains(string(out), `"result": "pass"`) {
		t.Fatalf("Python dialer did not pass:\n%s", out)
	}
	time.Sleep(200 * time.Millisecond)
	logs := h.logs.all()
	for _, want := range []string{"reach relay kind=punch gateway=" + h.id + " outcome=ok", "reach punch kind=answer outcome=ok",
		"reach quic kind=stream port=7443 outcome=ok"} {
		if !strings.Contains(logs, want) {
			t.Errorf("agent log lacks %q:\n%s", want, logs)
		}
	}
	// SECURITY: no address in the Python side's output (CWE-532).
	if strings.Contains(string(out), "127.0.0.1") {
		t.Errorf("the Python dialer printed an address:\n%s", out)
	}
	t.Logf("Python dialer:\n%s", out)
	// SHP-N3: aioquic offers the hybrid when its cryptography package can do ML-KEM, and the agent then picks it.
	const direct = `reach quic kind=conn via=quic outcome=ok key_exchange=`
	i := strings.Index(logs, direct)
	if i < 0 {
		t.Fatalf("the agent does not name the key exchange of the direct path:\n%s", logs)
	}
	word, _, _ := strings.Cut(logs[i+len(direct):], "\n")
	t.Logf("key exchange of the Python node's direct path (aioquic): %s", word)
	if word != `"`+KeyExchangeHybrid+`"` {
		t.Errorf("the pinned aioquic no longer brings the hybrid: %s", word)
	}
}

// pySSL is the Python node's own TLS (p2pnode.httpx.make_ssl_context) with one server; it prints what it can know.
const pySSL = `
import json, socket, ssl, sys
sys.path.insert(0, sys.argv[1])
from p2pnode import httpx
ctx = httpx.make_ssl_context({"ca_file": sys.argv[2]})
with socket.create_connection(("127.0.0.1", int(sys.argv[3])), timeout=10) as raw:
    with ctx.wrap_socket(raw, server_hostname=sys.argv[4]) as s:
        s.recv(1)  # so the server's session tickets are read before the close
        print(json.dumps({"openssl": ssl.OPENSSL_VERSION, "version": list(ssl.OPENSSL_VERSION_INFO[:2]), "tls": s.version(),
                          "can_name_group": hasattr(s, "group")}))
`

// TestPythonSSLKeyExchange: what the Python node's own TLS, the one inside a relayed stream, agrees on with a session of
// this package. It depends on the OpenSSL that Python is linked with: version 3.5 and newer offers the hybrid.
func TestPythonSSLKeyExchange(t *testing.T) {
	py := os.Getenv("P2P_PY_DIALER")
	if py == "" {
		t.Skip("set P2P_PY_DIALER to a Python with the node requirements and aioquic")
	}
	_, server := tlsPair(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificates[0].Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type end struct {
		cs  tls.ConnectionState
		err error
	}
	got := make(chan end, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- end{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		s := tls.Server(c, SessionTLS(server))
		_, err = s.Write([]byte{0}) // runs the handshake
		got <- end{s.ConnectionState(), err}
		_, _ = s.Read(make([]byte, 1)) // until the Python side closes
	}()
	node, err := filepath.Abs("../../../Python")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-c", pySSL, node, ca, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), testRelayName)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	e := <-got
	var py1 struct {
		OpenSSL      string `json:"openssl"`
		Version      [2]int `json:"version"`
		TLS          string `json:"tls"`
		CanNameGroup bool   `json:"can_name_group"`
	}
	if err := json.Unmarshal(out, &py1); err != nil || e.err != nil {
		t.Fatalf("%v, %v\n%s", err, e.err, out)
	}
	word := KeyExchange(e.cs)
	t.Logf("Python with %s, %s: %s (group %v); ssl module can name the group: %v", py1.OpenSSL, py1.TLS, word, e.cs.CurveID, py1.CanNameGroup)
	want := KeyExchangeClassical
	if py1.Version[0] > 3 || py1.Version[0] == 3 && py1.Version[1] >= 5 {
		want = KeyExchangeHybrid
	}
	if word != want {
		t.Errorf("%s gave %q, want %q", py1.OpenSSL, word, want)
	}
}
