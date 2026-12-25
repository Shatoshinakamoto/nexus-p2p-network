package main

// teleport_relay_test.go: a workspace travels through a relay, with the real programs and the commands of
// docs/features/teleport-workspace.md: p2preach relay, serve and forward, p2pnode accept and send, each as a process of
// its own (SHP-N7 over SHP-N1, N2, N3 and N15).
//
// A recorder stands where the relay stands: it has the relay's certificate, so it reads every byte the relay reads after
// the relay's own TLS, and passes it on to the real relay. It can also change one byte or cut the line, as a relay could.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// buildPrograms builds p2pnode and p2preach from this tree, with the race detector when the test has it.
func buildPrograms(t *testing.T) (node, reachCmd string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go command is not here to build the programs")
	}
	dir := t.TempDir()
	args := []string{"build", "-buildvcs=false", "-o", dir + string(filepath.Separator)}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "-race" && s.Value == "true" {
				args = append(args, "-race")
			}
		}
	}
	if out, err := exec.Command("go", append(args, ".", "../p2preach")...).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	end := ""
	if runtime.GOOS == "windows" {
		end = ".exe"
	}
	return filepath.Join(dir, "p2pnode"+end), filepath.Join(dir, "p2preach"+end)
}

// program is a command that runs beside the test.
type program struct {
	cmd      *exec.Cmd
	out, err syncBuffer
	done     chan struct{}
}

func start(t *testing.T, name string, args ...string) *program {
	t.Helper()
	p := &program{cmd: exec.Command(name, args...), done: make(chan struct{})}
	p.cmd.Env = append(os.Environ(), "P2P_REACH_TEST_ALLOW_ROOT=1") // a test container may run as root
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.err
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() { p.stop(t) })
	return p
}

// stop ends the program the way a person does and returns its exit code.
func (p *program) stop(t *testing.T) int {
	t.Helper()
	if runtime.GOOS == "windows" || p.cmd.Process.Signal(os.Interrupt) != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
		t.Errorf("%s did not stop:\n%s", filepath.Base(p.cmd.Path), p.err.String())
	}
	return p.cmd.ProcessState.ExitCode()
}

// waitFor waits until the program printed want on stderr. It returns false when the program ended without it.
func (p *program) waitFor(t *testing.T, want string) bool {
	t.Helper()
	for i := 0; i < 1500; i++ {
		if strings.Contains(p.err.String(), want) {
			return true
		}
		select {
		case <-p.done:
			return strings.Contains(p.err.String(), want)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("%s never printed %q:\n%s", filepath.Base(p.cmd.Path), want, p.err.String())
	return false
}

// relaySeat is the recorder.
type relaySeat struct {
	addr string
	mu   sync.Mutex
	data [][]byte                              // what was read, one entry for each connection and direction
	hurt func(p []byte) (out []byte, cut bool) // not nil: used once, on the first direction that carried hurtAfter bytes
}

const hurtAfter = 200 << 10 // in the middle of the pack: the test's checkout has a little over 512 KiB

// feed passes src on to dst, records it and hurts it when asked to.
func (s *relaySeat) feed(dst io.Writer, src io.Reader) {
	s.mu.Lock()
	n := len(s.data)
	s.data = append(s.data, nil)
	s.mu.Unlock()
	buf := make([]byte, 16<<10)
	for {
		k, err := src.Read(buf)
		p, cut := buf[:k], false
		s.mu.Lock()
		s.data[n] = append(s.data[n], p...)
		if s.hurt != nil && len(s.data[n]) > hurtAfter {
			p, cut = s.hurt(p)
			s.hurt = nil
		}
		s.mu.Unlock()
		if len(p) > 0 {
			if _, werr := dst.Write(p); werr != nil {
				return
			}
		}
		if err != nil || cut {
			return
		}
	}
}

func (s *relaySeat) set(f func([]byte) ([]byte, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hurt = f
}

// used reports whether the function that was set last has done its harm.
func (s *relaySeat) used() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hurt == nil
}

// all returns everything that was read and the size of the largest direction.
func (s *relaySeat) all() (b []byte, most int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.data {
		b, most = append(b, d...), max(most, len(d))
	}
	return b, most
}

func openSeat(t *testing.T, cert tls.Certificate, roots *x509.CertPool, relay string) *relaySeat {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &relaySeat{addr: ln.Addr().String()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				in := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				defer in.Close()
				d := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
				out, err := d.DialContext(ctx, "tcp", relay)
				if err != nil {
					return
				}
				defer out.Close()
				defer context.AfterFunc(ctx, func() { _ = in.Close(); _ = out.Close() })()
				go func() {
					s.feed(out, in)
					_ = out.Close()
					_ = in.Close()
				}()
				s.feed(in, out)
			}()
		}
	}()
	return s
}

// relayCert writes a certificate for 127.0.0.1 and returns its files and what the recorder needs of it.
func relayCert(t *testing.T, dir string) (certFile, keyFile string, pair tls.Certificate, roots *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if os.WriteFile(certFile, certPEM, 0o644) != nil || os.WriteFile(keyFile, keyPEM, 0o600) != nil {
		t.Fatal("cannot write the relay's certificate")
	}
	if pair, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pair, roots
}

// freeTCP returns a port that was free a moment ago, on TCP and on UDP (the relay takes both).
func freeTCP(t *testing.T) string {
	t.Helper()
	for i := 0; i < 256; i++ {
		// Reserve UDP first so Windows Hyper-V/WinNAT excluded UDP port ranges do not repeatedly reject TCP picks.
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		addr := pc.LocalAddr().String()
		ln, err := net.Listen("tcp", addr)
		_ = pc.Close()
		if err == nil {
			_ = ln.Close()
			_, port, _ := net.SplitHostPort(addr)
			return port
		}
		if i%32 == 31 {
			time.Sleep(25 * time.Millisecond)
		}
	}
	t.Fatal("no free port")
	return ""
}

func TestTeleportThroughARelay(t *testing.T) {
	nodeProg, reachProg := buildPrograms(t) // first: afterwards HOME is another one, without Go's caches
	laptop, home, into := teleportFleet(t)
	secretWord := make([]byte, 16)
	_, _ = rand.Read(secretWord)
	marker := "teleport-marker-" + hex.EncodeToString(secretWord)

	// The checkout holds the marker everywhere something can hold a name or a text.
	repo := filepath.Join(t.TempDir(), "folder-"+marker)
	write(t, repo, "committed.txt", strings.Repeat("committed "+marker+"\n", 50))
	testGit(t, repo, "init", "-q")
	testGit(t, repo, "add", "-A")
	testGit(t, repo, "commit", "-q", "-m", "message "+marker)
	testGit(t, repo, "checkout", "-q", "-b", "branch-"+marker)
	write(t, repo, "dir/"+marker+".txt", "a new file "+marker+"\n")
	bulk := make([]byte, 512<<10) // no more: with the race detector the secret scan needs seconds for one MiB
	_, _ = rand.Read(bulk)
	write(t, repo, "bulk.bin", string(bulk))

	// The relay and the recorder in its place.
	dir := t.TempDir()
	certFile, keyFile, pair, roots := relayCert(t, dir)
	relayPort := freeTCP(t)
	relay := start(t, reachProg, "relay", "--listen", "127.0.0.1:"+relayPort, "--name", "127.0.0.1", "--cert", certFile, "--key", keyFile, "--dial-allow-list", "on")
	seat := openSeat(t, pair, roots, "127.0.0.1:"+relayPort)
	relayArgs := []string{"--relay", "https://" + seat.addr + "/", "--ca", certFile, "--allow-private-relay", "--require-post-quantum", "on"}

	// The machine at home: an inbox on loopback, and the agent that lets the members of the fleet reach that port.
	inbox := start(t, nodeProg, home.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "127.0.0.1:0")...)
	inbox.waitFor(t, "waiting for workspaces on ")
	var hello struct {
		Listening string `json:"listening"`
	}
	for i := 0; json.Unmarshal([]byte(inbox.out.String()), &hello) != nil; i++ {
		if i > 500 {
			t.Fatalf("accept: %s", inbox.out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, inboxPort, err := net.SplitHostPort(hello.Listening)
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := fleetCall(t, fleetFlags{op: "devices", log: home.log}, "", "")
	agent := start(t, reachProg, append([]string{"serve", "--key-file", home.key, "--dial-allow-fleet", home.log, "--dial-allow-fleet-id", list["fleet_id"].(string),
		"--port-forward-ports", inboxPort}, relayArgs...)...)

	// The laptop: a forward to that port. It is tried until the agent is registered.
	homeKey, _ := hex.DecodeString(home.pub)
	local := "127.0.0.1:" + freeTCP(t)
	var fwd *program
	forward := func() {
		t.Helper()
		for i := 0; ; i++ {
			fwd = start(t, reachProg, append([]string{"forward", "--to", reach.RelayName(fleet.DeviceID(home.pub)) + ":" + strconv.Itoa(reach.DefaultPortForwardService),
				"--dialer-key-file", laptop.key, "--to-key", base64.StdEncoding.EncodeToString(homeKey), "--remote-port", inboxPort, "--listen", local}, relayArgs...)...)
			if fwd.waitFor(t, " open: ") {
				return
			}
			if i > 60 {
				t.Fatalf("no forward:\n%s\nagent:\n%s\nrelay:\n%s", fwd.err.String(), agent.err.String(), relay.err.String())
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	forward()
	if !strings.Contains(fwd.err.String(), "key exchange: "+reach.KeyExchangeHybrid) {
		t.Errorf("the forward: %s", fwd.err.String())
	}
	send := func() (int, map[string]any, string) {
		t.Helper()
		p := start(t, nodeProg, laptop.as("send", "--teleport-from", repo, "--teleport-to", home.pub, "--teleport-peer", local, "--teleport-yes")...)
		select {
		case <-p.done:
		case <-time.After(2 * time.Minute):
			t.Fatalf("send hangs:\n%s\ninbox:\n%s", p.err.String(), inbox.err.String())
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(p.out.String()), &out); err != nil {
			t.Fatalf("send: %q\n%s", p.out.String(), p.err.String())
		}
		return p.cmd.ProcessState.ExitCode(), out, p.err.String()
	}
	nothing := func(what string) {
		t.Helper()
		// The inbox may still be tidying up when the sender already knows.
		for i := 0; len(folderNames(t, into)) != 0; i++ {
			if i > 500 {
				t.Fatalf("%s left something behind: %q", what, folderNames(t, into))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := readText(t, filepath.Join(repo, "committed.txt")); !strings.Contains(got, marker) {
			t.Fatalf("%s changed the checkout", what)
		}
	}

	// A relay that changes one byte, and one that cuts the line in the middle: no workspace, and the sender is not told
	// that there is one.
	for name, hurt := range map[string]func([]byte) ([]byte, bool){
		"a changed byte": func(p []byte) ([]byte, bool) { p[len(p)/2] ^= 1; return p, false },
		"a cut line":     func(p []byte) ([]byte, bool) { return p[:len(p)/2], true },
	} {
		seat.set(hurt)
		code, out, text := send()
		if !seat.used() {
			t.Fatalf("%s: the pack did not go through the relay", name)
		}
		if code != 1 || out["ok"] != false || out["state"] != nil || out["receipt"] != nil {
			t.Fatalf("%s: exit %d %v %s", name, code, out, text)
		}
		nothing(name)
		if !alive(fwd) { // the forward may have ended with its session: a person starts it again
			forward()
		}
	}

	// The same way without harm.
	code, out, text := send()
	if code != 0 || out["state"] != teleport.StateMoved {
		t.Fatalf("send: exit %d %v %s\ninbox:\n%s", code, out, text, inbox.err.String())
	}
	arrivedIn := filepath.Join(into, filepath.Base(repo))
	for _, name := range []string{"committed.txt", "dir/" + marker + ".txt", "bulk.bin"} {
		if readText(t, filepath.Join(arrivedIn, filepath.FromSlash(name))) != readText(t, filepath.Join(repo, filepath.FromSlash(name))) {
			t.Errorf("%s is another file on the other machine", name)
		}
	}
	if got := testGit(t, arrivedIn, "log", "--format=%H %s", "-1") + testGit(t, arrivedIn, "branch", "--show-current"); got !=
		testGit(t, repo, "log", "--format=%H %s", "-1")+"branch-"+marker {
		t.Errorf("the history on the other machine: %s", got)
	}

	// SECURITY: what the relay could read. The recorder is not blind: it holds the relay's own words in the clear and as
	// many bytes as the pack has; but no text, no name, no word of the teleport session (CWE-319, NIST SC-8).
	seen, most := seat.all()
	if !bytes.Contains(seen, []byte("DIALK")) || most < int(out["bytes"].(float64)) {
		t.Fatalf("the recorder saw %d bytes in one direction, the pack has %v", most, out["bytes"])
	}
	for _, text := range []string{marker, "nexus-teleport", "NXTELEPORT", "nexus-portfwd", "# v2 git bundle", list["fleet_id"].(string), out["pack_id"].(string), out["head"].(string)} {
		if bytes.Contains(seen, []byte(text)) {
			t.Errorf("the relay can read %q", text)
		}
	}
	for _, p := range []*program{relay, agent, fwd, inbox} { // and nobody writes it down, but for the inbox, which names the new folder to its owner
		if p != inbox && strings.Contains(p.err.String()+p.out.String(), marker) {
			t.Errorf("%s logs the workspace", filepath.Base(p.cmd.Path))
		}
	}

	// The laptop is stolen: once it is removed, the inbox refuses it, although the forward is still open.
	offline(t, home, fleetFlags{op: "remove", device: laptop.pub})
	if code, out, text = send(); code != 1 || out["word"] != teleport.RefusedRemoved {
		t.Fatalf("a removed device: exit %d %v %s", code, out, text)
	}
	if n := folderNames(t, into); len(n) != 1 {
		t.Errorf("folders: %q", n)
	}
	if runtime.GOOS != "windows" {
		if code := inbox.stop(t); code != 0 {
			t.Errorf("accept ended with %d:\n%s", code, inbox.err.String())
		}
	}
}

func alive(p *program) bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
