// run_test.go -- tests of how the gateway program stops (run.go). The gateway itself is tested in internal/gateway;
// here a stand-in shows what serve does with it, and the test program starts itself as the real gateway program.
package gatewayrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain turns the test program into the gateway program when a test starts it that way.
func TestMain(m *testing.M) {
	if os.Getenv("GATEWAYRUN_TEST_PROGRAM") == "1" {
		os.Exit(Main("test-gateway"))
	}
	os.Exit(m.Run())
}

// slowStop is a gateway whose listener is gone at once and whose stop takes until release is closed.
type slowStop struct {
	listenErr error // when set, ListenAndServe fails with it
	once      sync.Once
	begun     chan struct{}
	release   chan struct{}
	complete  bool // written by the stop, read after serve has returned
	closed    int
	mu        sync.Mutex
}

func (s *slowStop) ListenAndServe() error {
	if s.listenErr != nil {
		return s.listenErr
	}
	<-s.begun
	return http.ErrServerClosed
}

func (s *slowStop) Close() {
	s.mu.Lock()
	s.closed++
	s.mu.Unlock()
	s.once.Do(func() {
		close(s.begun)
		<-s.release
		s.complete = true
	})
}

func newSlowStop() *slowStop {
	return &slowStop{begun: make(chan struct{}), release: make(chan struct{})}
}

// TestServeReturnsAfterTheWholeStop: the program used to end while the stop was still running.
func TestServeReturnsAfterTheWholeStop(t *testing.T) {
	gw, stop, unhooked := newSlowStop(), make(chan os.Signal, 1), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serve(gw, stop, func() { close(unhooked) }) }()
	stop <- os.Interrupt
	<-gw.begun
	select {
	case <-unhooked: // before the stop began, so a second Ctrl+C ends the program at once
	default:
		t.Error("the signals were not given back before the stop")
	}
	select {
	case err := <-done:
		t.Fatalf("serve returned (%v) before the stop was complete", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(gw.release)
	if err := <-done; err != nil || !gw.complete {
		t.Fatalf("after the stop: err=%v complete=%v", err, gw.complete)
	}
}

// TestServeWaitsForAStopByItself: a gateway that stops because its node listener failed is waited for as well.
func TestServeWaitsForAStopByItself(t *testing.T) {
	gw := newSlowStop()
	done := make(chan error, 1)
	go func() { done <- serve(gw, make(chan os.Signal), func() { t.Error("no signal came") }) }()
	go gw.Close()
	<-gw.begun
	close(gw.release)
	if err := <-done; err != nil || !gw.complete {
		t.Fatalf("after the stop: err=%v complete=%v", err, gw.complete)
	}
}

// TestServeDoesNotCloseAGatewayThatNeverServed: Close saves state, and with the port taken by another gateway the
// state files may be that one's.
func TestServeDoesNotCloseAGatewayThatNeverServed(t *testing.T) {
	gw := newSlowStop()
	gw.listenErr = errors.New("address in use")
	if err := serve(gw, make(chan os.Signal), func() {}); err != gw.listenErr {
		t.Fatalf("serve: %v", err)
	}
	if gw.closed != 0 {
		t.Fatal("the gateway was closed")
	}
}

// TestProgramAnswersItsLastRequest starts the real program, sends SIGTERM while a node is still writing an answer, and
// expects the whole answer, exit code 0 and the use of that request in the state file.
func TestProgramAnswersItsLastRequest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no way to send SIGTERM to another program")
	}
	const admin, enroll = "admin-key-0123456789abcdef", "enroll-token-0123456789"
	arrived, release := make(chan struct{}), make(chan struct{})
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(arrived)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]any{"role": "assistant", "content": "the last answer"},
			"done": true, "prompt_eval_count": 7, "eval_count": 5})
	}))
	defer node.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0") // a free port
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	var out bytes.Buffer
	prog := exec.Command(os.Args[0])
	prog.Env = append(os.Environ(), "GATEWAYRUN_TEST_PROGRAM=1", "GATEWAY_LISTEN="+addr, "GATEWAY_ADMIN_KEY="+admin,
		"GATEWAY_ENROLL_TOKEN="+enroll, "GATEWAY_STATE_FILE="+state, "GATEWAY_ATTACHMENT_DIR="+filepath.Join(dir, "a"),
		"GATEWAY_WORKSPACE_DIR="+filepath.Join(dir, "w"))
	prog.Stdout, prog.Stderr = &out, &out
	if err := prog.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- prog.Wait() }()
	defer func() { _ = prog.Process.Kill() }()

	call := func(path, key string, body any) (int, string, error) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", "http://"+addr+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer res.Body.Close()
		text, err := io.ReadAll(res.Body)
		return res.StatusCode, string(text), err
	}
	reg := map[string]any{"name": "n1", "kind": "gpu", "vram_gb": 24.0, "endpoint": node.URL, "models": []string{"m"}}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		status, text, err := call("/v1/nodes/register", enroll, reg)
		if status == 201 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the program does not take the node: %d %s %v", status, text, err)
		}
	}
	type answer struct {
		status int
		text   string
		err    error
	}
	last := make(chan answer, 1)
	go func() {
		s, text, err := call("/v1/chat/completions", admin, map[string]any{"model": "m",
			"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
		last <- answer{s, text, err}
	}()
	select {
	case <-arrived:
	case a := <-last:
		t.Fatalf("the request did not reach the node: %+v", a)
	}
	if err := prog.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// The program answers only after its listener is closed, so new callers are refused by then.
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(end) {
			t.Fatal("the program still listens after SIGTERM")
		}
	}
	close(release)
	if a := <-last; a.err != nil || a.status != 200 || !strings.Contains(a.text, "the last answer") {
		t.Fatalf("the last request: %+v", a)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the program did not end")
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Usage map[string]map[string]struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(saved.Usage); !strings.Contains(got, "{7 5}") {
		t.Fatalf("the use of the last request is not in the state file: %s", b)
	}
	if bytes.Contains(out.Bytes(), []byte(admin)) {
		t.Fatal("the admin key is in the program's output") // CWE-532
	}
}
