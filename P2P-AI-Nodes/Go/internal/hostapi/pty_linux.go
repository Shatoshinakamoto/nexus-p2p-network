package hostapi

// pty_linux.go -- a shell on a terminal of its own (Linux).
//
// Security controls: CWE-526 (variables from a short list), CWE-404 (every process of the shell's session is ended with it),
// CWE-403 (Go opens files close-on-exec; the shell gets its terminal and nothing else).
//
// Dependencies: Go standard library; golang.org/x/sys/unix (already used by this module).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type terminal struct {
	*os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	reaped bool // the shell's number may belong to somebody else from now on
	done   chan struct{}
	code   int
}

// keepEnv are the variables a shell gets from this program.
var keepEnv = []string{"HOME", "USER", "LOGNAME", "PATH", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"}

// startTerminal starts the shell. id is the id of the session, for the person who looks who is there.
func startTerminal(sh Shell, term, id string, rows, cols uint16) (*terminal, error) {
	failed := func() error { return refuse(RefusedFailed, "no terminal could be opened") }
	args := sh.Shell
	if len(args) == 0 {
		args = []string{os.Getenv("SHELL")}
		if !filepath.IsAbs(args[0]) {
			args[0] = "/bin/sh"
		}
	}
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, failed()
	}
	n := 0
	rc, err := m.SyscallConn()
	if err == nil {
		cerr := rc.Control(func(fd uintptr) {
			if err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err == nil {
				n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
			}
		})
		err = errors.Join(err, cerr)
	}
	if err != nil {
		_ = m.Close()
		return nil, failed()
	}
	t := &terminal{File: m, done: make(chan struct{})}
	t.resize(rows, cols)
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0) // #nosec G304 -- a number from the kernel
	if err != nil {
		_ = m.Close()
		return nil, failed()
	}
	// #nosec G204 -- SECURITY: program and arguments come from the owner's access file, never from the other machine (CWE-78)
	t.cmd = exec.Command(args[0], args[1:]...)
	t.cmd.Dir = sh.Folder
	if t.cmd.Dir == "" {
		t.cmd.Dir, _ = os.UserHomeDir()
	}
	for _, k := range keepEnv {
		if v, ok := os.LookupEnv(k); ok {
			t.cmd.Env = append(t.cmd.Env, k+"="+v)
		}
	}
	t.cmd.Env = append(t.cmd.Env, "TERM="+term, "SHELL="+args[0], "P2P_HOST_SESSION="+id)
	t.cmd.Stdin, t.cmd.Stdout, t.cmd.Stderr = s, s, s
	t.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	err = t.cmd.Start()
	_ = s.Close()
	if err != nil {
		_ = m.Close()
		return nil, refuse(RefusedFailed, "the shell of the access file cannot be started")
	}
	go func() {
		// The shell is not collected yet when it ends, so that its number stays its own while the rest is ended.
		for unix.Waitid(unix.P_PID, t.cmd.Process.Pid, nil, unix.WEXITED|unix.WNOWAIT, nil) == unix.EINTR { //nolint:revive // wait again
		}
		time.Sleep(300 * time.Millisecond) // for what the shell's last program still writes
		t.kill()
		t.mu.Lock()
		_ = t.cmd.Wait() // the code below says it
		t.reaped = true
		t.mu.Unlock()
		if t.code = t.cmd.ProcessState.ExitCode(); t.code < 0 { // ended by a signal
			t.code = 1
		}
		close(t.done)
	}()
	return t, nil
}

func (t *terminal) resize(rows, cols uint16) {
	if rc, err := t.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
		})
	}
}

// wait returns the exit code of the shell after its end.
func (t *terminal) wait() int {
	<-t.done
	return t.code
}

// stop ends the shell and closes its terminal. It can be called at any time and more than once.
func (t *terminal) stop() {
	t.kill()
	_ = t.Close()
}

// kill ends every process of the shell's session.
//
// Limit: a program that makes a session of its own (setsid) goes on, as it does after an SSH login.
func (t *terminal) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sid := t.cmd.Process.Pid; !t.reaped && sid > 1 { // SECURITY: never a signal to a number that is not the shell's any more
		for range 5 { // a process can make another one while it is being ended
			if !endSession(sid) {
				break
			}
		}
	}
}

// endSession ends the processes whose session is sid and reports whether there was one.
func endSession(sid int) bool {
	found := false
	dirs, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, p := range dirs {
		b, err := os.ReadFile(p) // #nosec G304 -- /proc/<number>/stat
		if err != nil {
			continue
		}
		// pid (name) state ppid pgrp session ...; the name can hold anything, so count from the last ")".
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(f) < 4 || f[0] == "Z" || f[3] != strconv.Itoa(sid) {
			continue
		}
		if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(p))); err == nil && pid > 1 {
			found = syscall.Kill(pid, syscall.SIGKILL) == nil || found
		}
	}
	return found
}
