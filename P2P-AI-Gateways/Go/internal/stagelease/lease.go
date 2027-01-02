// =============================================================================
// File: P2P-AI-Gateways/Go/internal/stagelease/lease.go
// Purpose: Fenced-epoch stage lease manager handling head/tail/gateway/link
//          failures with cancellation, lease expiry, no stale execution, and
//          bounded safe retries (NEXT_TODO.md:379).
// Security:
//   - CWE-362 / CWE-367 (TOCTOU / stale execution): every commit/heartbeat
//     must match exact (stageID, peerID, epoch, nonce) and active unexpired lease.
//   - CWE-294 (replay): each grant increments a monotonic epoch and generates
//     a CSPRNG 16-byte nonce so cancelled/expired attempts cannot replay.
//   - CWE-639 / CWE-203 (tenant isolation): foreign tenants get ErrNotFound.
//   - CWE-400: retry count capped by MaxRetries (default 3).
// =============================================================================

package stagelease

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// DefaultMaxRetries caps automatic rescheduling attempts per stage (CWE-400).
	DefaultMaxRetries = 3
	// MaxLeaseTTL caps single lease duration.
	MaxLeaseTTL = 10 * time.Minute
)

var (
	// ErrInvalidInput is returned for malformed IDs or TTLs.
	ErrInvalidInput = errors.New("stagelease: invalid input")
	// ErrNotFound is returned for unknown or cross-tenant stage IDs.
	ErrNotFound = errors.New("stagelease: stage lease not found")
	// ErrStaleFence is returned when an expired, cancelled, or superseded worker attempts execution.
	ErrStaleFence = errors.New("stagelease: stale or mismatched lease fence")
	// ErrRetriesExhausted is returned when a stage exceeds MaxRetries.
	ErrRetriesExhausted = errors.New("stagelease: retry budget exhausted")
)

// State tracks one stage lease lifecycle.
type State string

const (
	StateActive    State = "active"
	StateExpired   State = "expired"
	StateCancelled State = "cancelled"
	StateCompleted State = "completed"
)

// Lease is an immutable snapshot of a stage execution lease.
type Lease struct {
	StageID   string
	Tenant    string
	PeerID    string
	Epoch     int64
	Nonce     string
	State     State
	Attempts  int
	ExpiresAt time.Time
}

// Manager coordinates fenced stage leases and safe retries.
type Manager struct {
	mu         sync.Mutex
	maxRetries int
	leases     map[string]*Lease
}

// New returns a Manager enforcing maxRetries (>= 1, clamped to DefaultMaxRetries if <= 0).
func New(maxRetries int) *Manager {
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	return &Manager{
		maxRetries: maxRetries,
		leases:     make(map[string]*Lease),
	}
}

func randomNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("stagelease: nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// Grant issues or re-issues a monotonically fenced lease to peerID.
func (m *Manager) Grant(tenant, stageID, peerID string, ttl time.Duration, now time.Time) (Lease, error) {
	if tenant == "" || stageID == "" || peerID == "" || ttl <= 0 || ttl > MaxLeaseTTL {
		return Lease{}, fmt.Errorf("%w: tenant, stage, peer, and bounded ttl required", ErrInvalidInput)
	}
	nonce, err := randomNonce()
	if err != nil {
		return Lease{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.leases[stageID]; ok {
		if cur.Tenant != tenant {
			return Lease{}, ErrNotFound
		}
		if cur.State == StateActive && now.Before(cur.ExpiresAt) {
			return Lease{}, fmt.Errorf("%w: stage already has active lease", ErrStaleFence)
		}
		if cur.Attempts >= m.maxRetries+1 {
			return Lease{}, ErrRetriesExhausted
		}
		cur.PeerID = peerID
		cur.Epoch++
		cur.Nonce = nonce
		cur.State = StateActive
		cur.Attempts++
		cur.ExpiresAt = now.Add(ttl)
		return *cur, nil
	}
	l := &Lease{
		StageID:   stageID,
		Tenant:    tenant,
		PeerID:    peerID,
		Epoch:     1,
		Nonce:     nonce,
		State:     StateActive,
		Attempts:  1,
		ExpiresAt: now.Add(ttl),
	}
	m.leases[stageID] = l
	return *l, nil
}

// Verify checks that (peerID, epoch, nonce) still owns an active, unexpired lease.
func (m *Manager) Verify(tenant, stageID, peerID string, epoch int64, nonce string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[stageID]
	if !ok || l.Tenant != tenant {
		return ErrNotFound
	}
	if l.State == StateActive && !now.Before(l.ExpiresAt) {
		l.State = StateExpired
	}
	if l.State != StateActive || l.PeerID != peerID || l.Epoch != epoch || l.Nonce != nonce {
		return ErrStaleFence
	}
	return nil
}

// Cancel immediately revokes an active lease so late worker outputs are rejected.
func (m *Manager) Cancel(tenant, stageID string) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[stageID]
	if !ok || l.Tenant != tenant {
		return Lease{}, ErrNotFound
	}
	l.State = StateCancelled
	return *l, nil
}

// Complete marks a stage finished only when the caller holds the current active fence.
func (m *Manager) Complete(tenant, stageID, peerID string, epoch int64, nonce string, now time.Time) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[stageID]
	if !ok || l.Tenant != tenant {
		return Lease{}, ErrNotFound
	}
	if l.State == StateActive && !now.Before(l.ExpiresAt) {
		l.State = StateExpired
	}
	if l.State != StateActive || l.PeerID != peerID || l.Epoch != epoch || l.Nonce != nonce {
		return Lease{}, ErrStaleFence
	}
	l.State = StateCompleted
	return *l, nil
}

// FailPeer expires every active lease assigned to failedPeer (head/tail kill recovery).
func (m *Manager) FailPeer(failedPeer string) []Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	var affected []Lease
	for _, l := range m.leases {
		if l.State == StateActive && l.PeerID == failedPeer {
			l.State = StateExpired
			affected = append(affected, *l)
		}
	}
	return affected
}
