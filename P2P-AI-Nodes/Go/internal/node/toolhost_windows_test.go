//go:build windows

package node

// toolhost_windows_test.go - checks that the AppContainer launcher (toolhost_windows.go)
// really isolates the toolkit on Windows: no loopback or internet connections, no files
// outside the two granted folders, no child processes, and the toolkit still works.
//
// Two levels: (1) the test binary itself is started in the AppContainer as a raw child, so
// the operating system's own enforcement is tested without the Node.js permission model on
// top; the same child started normally is the control. (2) the real fake toolkit under
// Node.js with network_isolation "required".

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func init() { containedChildHook = containedChild }

// containedChild runs in the child: it tries each access and prints one JSON line.
func containedChild() int {
	res := map[string]bool{}
	if c, err := net.DialTimeout("tcp", os.Getenv("P2P_TEST_DIAL"), 3*time.Second); err == nil {
		res["loopback"] = true
		c.Close()
	}
	if c, err := net.DialTimeout("tcp", "1.1.1.1:443", 3*time.Second); err == nil {
		res["internet"] = true
		c.Close()
	}
	if _, err := os.ReadFile(os.Getenv("P2P_TEST_OUTSIDE")); err == nil {
		res["outside"] = true
	}
	if _, err := os.ReadFile(os.Getenv("P2P_TEST_INSIDE")); err == nil {
		res["inside"] = true
	}
	if os.WriteFile(os.Getenv("P2P_TEST_WRITE"), []byte("w"), 0o600) == nil {
		res["write"] = true
	}
	if exec.Command(os.Getenv("SystemRoot")+`\System32\whoami.exe`).Run() == nil {
		res["spawn"] = true
	}
	b, _ := json.Marshal(res)
	os.Stdout.Write(append(b, '\n'))
	return 0
}

func TestStartContainedRawChild(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	kit, root := filepath.Join(base, "kit"), filepath.Join(base, "root")
	for _, d := range []string{kit, root} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The child program must sit in the granted folder (the test binary's own folder is not).
	exe := filepath.Join(kit, "child.exe")
	src, _ := os.ReadFile(self)
	if err := os.WriteFile(exe, src, 0o700); err != nil {
		t.Fatal(err)
	}
	inside, outside := filepath.Join(kit, "in.txt"), filepath.Join(base, "secret.txt")
	for _, p := range []string{inside, outside} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	env := []string{"P2P_TEST_CONTAINED_CHILD=1", "P2P_TEST_DIAL=" + ln.Addr().String(), "P2P_TEST_OUTSIDE=" + outside,
		"P2P_TEST_INSIDE=" + inside, "P2P_TEST_WRITE=" + filepath.Join(root, "w.txt"), "SystemRoot=" + os.Getenv("SystemRoot")}

	// Control: the same child without the AppContainer reaches the listener and the outside file.
	ctl := exec.Command(exe, "-test.run=^$")
	ctl.Env = env
	out, err := ctl.Output()
	var free map[string]bool
	if err != nil || json.Unmarshal(out, &free) != nil || !free["loopback"] || !free["outside"] {
		t.Fatalf("control run: %v %s", err, out)
	}
	accepted.Store(0)

	proc, stdin, stdout, stderr, err := startContained(exe, []string{"-test.run=^$"}, env, kit, kit, root)
	if err != nil {
		t.Fatalf("startContained: %v", err)
	}
	stdin.Close()
	go io.Copy(io.Discard, stderr)
	line, _ := bufio.NewReader(stdout).ReadBytes('\n')
	_ = proc.Wait()
	var got map[string]bool
	if json.Unmarshal(line, &got) != nil {
		t.Fatalf("child output: %q", line)
	}
	t.Logf("contained child: %v", got)
	if got["loopback"] || accepted.Load() != 0 || got["internet"] {
		t.Fatalf("contained child reached the network: %v", got)
	}
	if got["outside"] {
		t.Fatal("contained child read a file outside the granted folders")
	}
	if got["spawn"] {
		t.Fatal("contained child started another process")
	}
	if !got["inside"] || !got["write"] {
		t.Fatalf("contained child could not use its granted folders: %v", got)
	}
	// Kill is safe after Wait.
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill after wait: %v", err)
	}
}

func TestToolHostAppContainerRequired(t *testing.T) {
	bin := nodeForTests(t)
	wm := toolWM(t)
	if err := os.MkdirAll(filepath.Join(wm.rootPath, "ws1"), 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(wm.rootPath, "ws1", "in.txt")
	if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := toolCfg(bin)
	cfg.NetworkIsolation = "required"
	h, err := NewToolHost(cfg, wm, fakeKit(t, "", "fake-kit"))
	if err != nil {
		t.Fatalf("toolkit with required isolation: %v", err)
	}
	defer h.Close()
	if h.Describe()["network_isolated"] != true {
		t.Fatal("not isolated")
	}
	if r, err := call(t, h, "echo", map[string]any{"q": "hi"}, 10*time.Second); err != nil || r.Structured["args"].(map[string]any)["q"] != "hi" {
		t.Fatalf("echo in the AppContainer: %v %v", r, err)
	}
	if r, _ := call(t, h, "readfile", map[string]any{"path": filepath.Join(h.root, "ws1", "in.txt")}, 10*time.Second); r == nil || r.Structured["read"] != true {
		t.Fatalf("read inside the workspace: %v", r)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	r, _ := call(t, h, "net", map[string]any{"port": ln.Addr().(*net.TCPAddr).Port}, 10*time.Second)
	if r == nil || r.Structured["connected"] == true || accepted.Load() != 0 {
		t.Fatalf("toolkit in the AppContainer reached loopback: %v", r)
	}
}

// lockedBuf is a log sink that is safe for the supervisor's goroutines.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestToolHostAutoRefusalNoFallback checks that a toolkit refused at the handshake (wrong
// version) under "auto" is not started a second time outside the AppContainer.
func TestToolHostAutoRefusalNoFallback(t *testing.T) {
	bin := nodeForTests(t)
	wm := toolWM(t)
	kit := fakeKit(t, "", "fake-kit")
	kit.Version = "1.0.0" // the fake server answers 9.9.9
	var buf lockedBuf
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	cfg := toolCfg(bin)
	cfg.NetworkIsolation = "auto"
	h, err := NewToolHost(cfg, wm, kit)
	if err == nil {
		h.Close()
		t.Fatal("a toolkit with the wrong version started")
	}
	if !strings.Contains(err.Error(), "not the expected server or version") {
		t.Fatalf("error: %v", err)
	}
	if strings.Contains(buf.String(), "running it without") {
		t.Fatalf("refused toolkit was retried without isolation:\n%s", buf.String())
	}
}
