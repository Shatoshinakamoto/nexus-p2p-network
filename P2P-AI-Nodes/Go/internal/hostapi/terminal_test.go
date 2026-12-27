//go:build linux

package hostapi

// terminal_test.go -- a shell on the other machine: what it gets, what it does not get, and how it ends.

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// shell is a terminal session under way.
type shell struct {
	in    *io.PipeWriter
	out   *buffer
	sizes chan Size
	end   chan struct{}
	code  int
	err   error
}

func (m *machine) shell(to *machine) *shell {
	r, w := io.Pipe()
	s := &shell{in: w, out: &buffer{}, sizes: make(chan Size), end: make(chan struct{})}
	go func() {
		defer close(s.end)
		s.code, s.err = m.client(to).Terminal(background, "xterm-256color", Size{Rows: 30, Cols: 100}, s.sizes, r, s.out)
		_ = r.Close()
	}()
	m.t.Cleanup(func() { _ = w.Close() })
	return s
}

func (s *shell) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.end:
	case <-time.After(20 * time.Second):
		t.Fatalf("the session does not end: %s", s.out)
	}
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// child starts a program in the shell that goes on in the background, and returns its number.
func (s *shell) child(t *testing.T, folder string) int {
	t.Helper()
	_, _ = io.WriteString(s.in, "sleep 300 & echo $! > pid\n")
	n := 0
	eventually(t, "the program runs", func() bool {
		b, _ := os.ReadFile(filepath.Join(folder, "pid"))
		n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return n > 1 && alive(n)
	})
	return n
}

func TestTerminal(t *testing.T) {
	t.Setenv("P2P_FLEET_API_KEY", "must-not-be-handed-on")
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, Terminal: true})
	b.serve(true)
	s := a.shell(b)
	_, _ = io.WriteString(s.in, "pwd; tty; stty size; env; echo TERM=$TERM\n")
	eventually(t, "the shell answers", func() bool { return strings.Contains(s.out.String(), "TERM=xterm-256color") })
	out := s.out.String()
	if !strings.Contains(out, b.work) || !strings.Contains(out, "/dev/pts/") || !strings.Contains(out, "30 100") || !strings.Contains(out, "P2P_HOST_SESSION=") {
		t.Errorf("%s", out)
	}
	if strings.Contains(out, "must-not-be-handed-on") {
		t.Error("a key of this program's environment is in the shell")
	}
	s.sizes <- Size{Rows: 11, Cols: 22}
	eventually(t, "the new size", func() bool {
		_, _ = io.WriteString(s.in, "stty size\n")
		time.Sleep(50 * time.Millisecond)
		return strings.Contains(s.out.String(), "11 22")
	})
	pid := s.child(t, b.work)
	_, _ = io.WriteString(s.in, "echo last words; exit 7\n")
	s.wait(t)
	if s.code != 7 || s.err != nil || !strings.Contains(s.out.String(), "last words") {
		t.Errorf("%d %v %s", s.code, s.err, s.out)
	}
	eventually(t, "nothing of the session is left", func() bool { return !alive(pid) })
	// The server writes the session's end line after it has told the caller the exit code.
	eventually(t, "the end is on record", func() bool { return strings.Contains(b.audits(), "exit=7") })
	if log := b.audits(); strings.Contains(log, "last words") {
		t.Errorf("audit: %s", log)
	}
}

// Every way a session can end takes the shell and what it started with it.
func TestTerminalEnds(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	lines := []Device{{Device: a.pub, Terminal: true}, {Device: c.pub, Terminal: true}}
	b.allow(nil, lines...)
	stop := b.serve(true)
	for name, x := range map[string]struct {
		do   func(s *shell)
		word string
	}{
		"the caller leaves":      {func(s *shell) { _, _ = s.in.Write([]byte{'x', 0x1d}) }, ""},
		"ended by the person":    {func(*shell) { _, err := b.list.End("all"); must(t, err) }, RefusedEnded},
		"the line is taken away": {func(*shell) { b.allow(nil, lines[1]) }, RefusedNotAllowed},
	} {
		b.allow(nil, lines...)
		_ = os.Remove(filepath.Join(b.work, "pid"))
		s := a.shell(b)
		pid := s.child(t, b.work)
		x.do(s)
		s.wait(t)
		if Word(s.err) != x.word {
			t.Errorf("%s: %v", name, s.err)
		}
		eventually(t, name+": the program is gone", func() bool { return !alive(pid) })
	}
	_ = os.Remove(filepath.Join(b.work, "pid"))
	s := c.shell(b)
	pid := s.child(t, b.work)
	a.op(fleet.KindRemove, c.pub, b)
	s.wait(t)
	refusedAs(t, s.err, RefusedRemoved)
	eventually(t, "removed: the program is gone", func() bool { return !alive(pid) })

	b.allow(nil, lines[0])
	_ = os.Remove(filepath.Join(b.work, "pid"))
	s = a.shell(b)
	pid = s.child(t, b.work)
	stop()
	s.wait(t)
	eventually(t, "server stopped: the program is gone", func() bool { return !alive(pid) })
}

// Without the switch of the command line the line of the device opens nothing; a shell that is missing is a refusal.
func TestTerminalIsASwitchOfItsOwn(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, Terminal: true, Chats: true})
	stop := b.serve(false)
	s := a.shell(b)
	s.wait(t)
	refusedAs(t, s.err, RefusedNotAllowed)
	stop()
	b.allow(func(x *Access) { x.Terminal.Shell = []string{"/nonexistent/shell"} }, Device{Device: a.pub, Terminal: true})
	b.serve(true)
	s = a.shell(b)
	s.wait(t)
	refusedAs(t, s.err, RefusedFailed)
}
