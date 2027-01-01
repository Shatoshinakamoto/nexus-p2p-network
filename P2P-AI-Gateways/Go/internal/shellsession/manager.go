// Package shellsession provides a sandboxed, bounded process session manager
// (CCR-6) with argv-only execution, strict output ring-buffer caps,
// concurrent session limits, idle timeout reaping, and tenant isolation.
//
// Capability contract:
//   - needs: OS process execution (os/exec), monotonic/wall clock
//   - fails: ErrEmptyArgv, ErrShellNotAllowed, ErrMaxSessions, ErrSessionNotFound, ErrTenantMismatch, ErrSessionClosed
//   - provide: Manager.Start, Manager.Read, Manager.Write, Manager.Stop, Manager.ReapIdle, Manager.List
package shellsession

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrEmptyArgv       = errors.New("shellsession: argv must not be empty")
	ErrShellNotAllowed = errors.New("shellsession: shell binaries are not allowed")
	ErrEmptyTenant     = errors.New("shellsession: tenant_id must not be empty")
	ErrMaxSessions     = errors.New("shellsession: max concurrent sessions reached")
	ErrSessionNotFound = errors.New("shellsession: session not found")
	ErrTenantMismatch  = errors.New("shellsession: tenant does not own session")
	ErrSessionClosed   = errors.New("shellsession: session is closed")
)

const (
	DefaultMaxSessions    = 8
	DefaultMaxOutputBytes = 64 * 1024
	DefaultIdleTimeout    = 5 * time.Minute
)

// Config configures a shellsession Manager.
type Config struct {
	MaxSessions    int
	MaxOutputBytes int
	IdleTimeout    time.Duration
	Now            func() time.Time
}

// SessionInfo describes a managed process session.
type SessionInfo struct {
	ID         string
	TenantID   string
	Argv       []string
	StartedAt  time.Time
	LastActive time.Time
	Running    bool
	ExitCode   int
	HasExited  bool
}

// ReadResult contains bounded output from a session's ring buffer.
type ReadResult struct {
	Data         []byte
	TotalBytes   int64
	DroppedBytes int64
	Running      bool
	HasExited    bool
	ExitCode     int
}

// ringBuffer is a thread-safe fixed-capacity circular byte buffer.
type ringBuffer struct {
	mu      sync.Mutex
	buf     []byte
	cap     int
	start   int
	size    int
	total   int64
	dropped int64
}

func newRingBuffer(capacity int) *ringBuffer {
	if capacity <= 0 {
		capacity = DefaultMaxOutputBytes
	}
	return &ringBuffer{
		buf: make([]byte, capacity),
		cap: capacity,
	}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	n := len(p)
	r.total += int64(n)
	if n >= r.cap {
		// Keep only the last r.cap bytes.
		r.dropped += int64(r.size) + int64(n-r.cap)
		copy(r.buf, p[n-r.cap:])
		r.start = 0
		r.size = r.cap
		return n, nil
	}

	overflow := r.size + n - r.cap
	if overflow > 0 {
		r.start = (r.start + overflow) % r.cap
		r.size -= overflow
		r.dropped += int64(overflow)
	}

	for _, b := range p {
		idx := (r.start + r.size) % r.cap
		r.buf[idx] = b
		r.size++
	}
	return n, nil
}

func (r *ringBuffer) Snapshot() (data []byte, total, dropped int64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]byte, r.size)
	if r.size > 0 {
		first := r.cap - r.start
		if first >= r.size {
			copy(out, r.buf[r.start:r.start+r.size])
		} else {
			copy(out, r.buf[r.start:])
			copy(out[first:], r.buf[:r.size-first])
		}
	}
	return out, r.total, r.dropped
}

type session struct {
	mu         sync.Mutex
	id         string
	tenantID   string
	argv       []string
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	stdin      io.WriteCloser
	output     *ringBuffer
	startedAt  time.Time
	lastActive time.Time
	running    bool
	hasExited  bool
	exitCode   int
}

// Manager manages bounded, tenant-isolated, argv-only process sessions.
type Manager struct {
	mu             sync.Mutex
	sessions       map[string]*session
	seq            uint64
	maxSessions    int
	maxOutputBytes int
	idleTimeout    time.Duration
	now            func() time.Time
}

// NewManager creates a new bounded process session Manager.
func NewManager(cfg Config) *Manager {
	maxSessions := cfg.MaxSessions
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	maxOutput := cfg.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Manager{
		sessions:       make(map[string]*session),
		maxSessions:    maxSessions,
		maxOutputBytes: maxOutput,
		idleTimeout:    idle,
		now:            nowFn,
	}
}

func isShellBinary(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh":
		return true
	default:
		return false
	}
}

// Start launches a new sandboxed argv-only process session for tenantID.
func (m *Manager) Start(ctx context.Context, tenantID string, argv []string, env []string) (SessionInfo, error) {
	if strings.TrimSpace(tenantID) == "" {
		return SessionInfo{}, ErrEmptyTenant
	}
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return SessionInfo{}, ErrEmptyArgv
	}
	if isShellBinary(argv[0]) {
		return SessionInfo{}, ErrShellNotAllowed
	}

	m.mu.Lock()
	active := 0
	for _, s := range m.sessions {
		s.mu.Lock()
		if s.running {
			active++
		}
		s.mu.Unlock()
	}
	if active >= m.maxSessions {
		m.mu.Unlock()
		return SessionInfo{}, ErrMaxSessions
	}
	m.seq++
	id := fmt.Sprintf("sess-%d", m.seq)
	m.mu.Unlock()

	procCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(procCtx, argv[0], argv[1:]...)
	if len(env) > 0 {
		cmd.Env = append([]string(nil), env...)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("shellsession: stdin pipe: %w", err)
	}
	rb := newRingBuffer(m.maxOutputBytes)
	cmd.Stdout = rb
	cmd.Stderr = rb

	if err := cmd.Start(); err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("shellsession: start: %w", err)
	}

	now := m.now()
	argvCopy := append([]string(nil), argv...)
	s := &session{
		id:         id,
		tenantID:   tenantID,
		argv:       argvCopy,
		cmd:        cmd,
		cancel:     cancel,
		stdin:      stdin,
		output:     rb,
		startedAt:  now,
		lastActive: now,
		running:    true,
	}

	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()

	go func() {
		waitErr := cmd.Wait()
		code := 0
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		s.mu.Lock()
		s.running = false
		s.hasExited = true
		s.exitCode = code
		s.lastActive = m.now()
		s.mu.Unlock()
	}()

	return SessionInfo{
		ID:         s.id,
		TenantID:   s.tenantID,
		Argv:       argvCopy,
		StartedAt:  s.startedAt,
		LastActive: s.lastActive,
		Running:    true,
	}, nil
}

func (m *Manager) getOwned(tenantID, sessionID string) (*session, error) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	m.mu.Unlock()
	if !ok {
		return nil, ErrSessionNotFound
	}
	if s.tenantID != tenantID {
		return nil, ErrTenantMismatch
	}
	return s, nil
}

// Read returns the current bounded output ring buffer for the session.
func (m *Manager) Read(tenantID, sessionID string) (ReadResult, error) {
	s, err := m.getOwned(tenantID, sessionID)
	if err != nil {
		return ReadResult{}, err
	}
	data, total, dropped := s.output.Snapshot()
	s.mu.Lock()
	s.lastActive = m.now()
	res := ReadResult{
		Data:         data,
		TotalBytes:   total,
		DroppedBytes: dropped,
		Running:      s.running,
		HasExited:    s.hasExited,
		ExitCode:     s.exitCode,
	}
	s.mu.Unlock()
	return res, nil
}

// Write writes bytes to the session's stdin if it is still running.
func (m *Manager) Write(tenantID, sessionID string, data []byte) (int, error) {
	s, err := m.getOwned(tenantID, sessionID)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return 0, ErrSessionClosed
	}
	s.lastActive = m.now()
	stdin := s.stdin
	s.mu.Unlock()

	return stdin.Write(data)
}

// Stop terminates a running session and closes its stdin.
func (m *Manager) Stop(tenantID, sessionID string) error {
	s, err := m.getOwned(tenantID, sessionID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	cancel := s.cancel
	stdin := s.stdin
	s.lastActive = m.now()
	s.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	if cancel != nil {
		cancel()
	}
	return nil
}

// ReapIdle stops and removes sessions that have been idle longer than IdleTimeout.
func (m *Manager) ReapIdle(now time.Time) int {
	m.mu.Lock()
	var toStop []*session
	var toDelete []string
	for id, s := range m.sessions {
		s.mu.Lock()
		idle := now.Sub(s.lastActive) >= m.idleTimeout
		if idle {
			toStop = append(toStop, s)
			toDelete = append(toDelete, id)
		}
		s.mu.Unlock()
	}
	for _, id := range toDelete {
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	for _, s := range toStop {
		s.mu.Lock()
		cancel := s.cancel
		stdin := s.stdin
		s.mu.Unlock()
		if stdin != nil {
			_ = stdin.Close()
		}
		if cancel != nil {
			cancel()
		}
	}
	return len(toDelete)
}

// List returns all sessions owned by tenantID.
func (m *Manager) List(tenantID string) []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []SessionInfo
	for _, s := range m.sessions {
		if s.tenantID != tenantID {
			continue
		}
		s.mu.Lock()
		out = append(out, SessionInfo{
			ID:         s.id,
			TenantID:   s.tenantID,
			Argv:       append([]string(nil), s.argv...),
			StartedAt:  s.startedAt,
			LastActive: s.lastActive,
			Running:    s.running,
			ExitCode:   s.exitCode,
			HasExited:  s.hasExited,
		})
		s.mu.Unlock()
	}
	return out
}
