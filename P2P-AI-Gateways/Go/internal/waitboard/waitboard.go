// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waitboard/waitboard.go
// Purpose: Non-interrupting parallel wait timers (U40 / WAIT-04) so agent turns
//          and orchestrators can park up to 16 bounded waits (1..=900 s) while
//          continuing independent ready tasks and waking reactively on events.
// Security:
//   - CWE-400 (resource exhaustion): hard cap MaxDuration (900 s), min 1 s,
//     MaxActivePerTenant (16), MaxTotalWaitBudget (7200 s default), MaxEventIDs (8).
//   - CWE-639 / CWE-203 (tenant isolation & probing): every read/cancel/event
//     checks tenant ownership and returns ErrNotFound on mismatch.
//   - CWE-330 (unpredictable IDs): wait IDs use crypto/rand (16 bytes hex).
//   - CCR-1 / CCR-5: zero busy-spin polling; OS time.Timer + closed Done chan.
// =============================================================================

package waitboard

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// MinDuration is the shortest allowed wait timer increment.
	MinDuration = 1 * time.Second
	// MaxDuration is the hard 15-minute ceiling per individual wait timer.
	MaxDuration = 900 * time.Second
	// DefaultBudget is the default cumulative active+scheduled wait budget per tenant.
	DefaultBudget = 7200 * time.Second
	// MaxActivePerTenant caps concurrent waiting timers per tenant (CWE-400).
	MaxActivePerTenant = 16
	// MaxEventIDs caps wake_on event subscriptions per timer (CWE-400).
	MaxEventIDs = 8
	// MaxLabelBytes caps timer label length (CWE-20 / CWE-117).
	MaxLabelBytes = 128
	// MaxIDBytes caps tenant/event/task identifier length (CWE-20).
	MaxIDBytes = 128
)

var (
	// ErrInvalidInput is returned for malformed IDs, labels, or out-of-range durations.
	ErrInvalidInput = errors.New("waitboard: invalid input")
	// ErrLimitExceeded is returned when active count or wait budget caps would be exceeded.
	ErrLimitExceeded = errors.New("waitboard: limit exceeded")
	// ErrNotFound is returned for unknown or cross-tenant wait IDs (CWE-203, CWE-639).
	ErrNotFound = errors.New("waitboard: wait timer not found")
)

// Reason describes why a wait timer resolved.
type Reason string

const (
	ReasonActive    Reason = "active"
	ReasonTimer     Reason = "timer"
	ReasonEvent     Reason = "event"
	ReasonCancelled Reason = "cancelled"
)

// Request configures a new parallel wait timer.
type Request struct {
	Tenant   string
	Label    string
	Duration time.Duration
	WakeOn   []string
}

// Snapshot is an immutable point-in-time view of a wait timer.
type Snapshot struct {
	ID         string
	Tenant     string
	Label      string
	WakeOn     []string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ResolvedAt time.Time
	Reason     Reason
	EventID    string
}

// Active reports whether the timer has not yet resolved.
func (s Snapshot) Active() bool {
	return s.Reason == ReasonActive
}

// Remaining returns non-negative remaining time as of now.
func (s Snapshot) Remaining(now time.Time) time.Duration {
	if !s.Active() {
		return 0
	}
	d := s.ExpiresAt.Sub(now)
	if d < 0 {
		return 0
	}
	return d
}

// Task describes a unit of work that may depend on zero or more wait timer IDs.
type Task struct {
	ID        string
	BlockedBy []string
}

// Options configures a Board instance.
type Options struct {
	Clock       func() time.Time
	MaxActive   int
	TotalBudget time.Duration
	// UseRealTimers schedules time.AfterFunc for OS-backed wakeup when true (default when Clock == nil).
	UseRealTimers bool
}

type entry struct {
	snap  Snapshot
	done  chan struct{}
	timer *time.Timer
}

// Board manages tenant-isolated, bounded parallel wait timers.
type Board struct {
	mu            sync.Mutex
	clock         func() time.Time
	useRealTimers bool
	maxActive     int
	totalBudget   time.Duration
	entries       map[string]*entry
	byTenant      map[string]map[string]*entry
	dagsByTenant  map[string]map[string]*WaitDAG
	spentBudget   map[string]time.Duration
}

// New returns a configured WaitBoard with fail-closed default bounds.
func New(opts Options) *Board {
	clock := opts.Clock
	useReal := opts.UseRealTimers
	if clock == nil {
		clock = time.Now
		useReal = true
	}
	maxActive := opts.MaxActive
	if maxActive <= 0 || maxActive > MaxActivePerTenant {
		maxActive = MaxActivePerTenant
	}
	budget := opts.TotalBudget
	if budget <= 0 {
		budget = DefaultBudget
	}
	return &Board{
		clock:         clock,
		useRealTimers: useReal,
		maxActive:     maxActive,
		totalBudget:   budget,
		entries:       make(map[string]*entry),
		byTenant:      make(map[string]map[string]*entry),
		spentBudget:   make(map[string]time.Duration),
	}
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func cleanLabel(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if t == "" || len(t) > MaxLabelBytes {
		return "", false
	}
	for i := 0; i < len(t); i++ {
		if t[i] < 0x20 || t[i] == 0x7f {
			return "", false
		}
	}
	return t, true
}

func newWaitID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("waitboard: generate id: %w", err)
	}
	return "wt_" + hex.EncodeToString(raw[:]), nil
}

// Register parks a new bounded parallel wait timer and returns its snapshot plus reactive Done channel.
func (b *Board) Register(req Request) (Snapshot, <-chan struct{}, error) {
	if !validID(req.Tenant) {
		return Snapshot{}, nil, fmt.Errorf("%w: invalid tenant id", ErrInvalidInput)
	}
	label, ok := cleanLabel(req.Label)
	if !ok {
		return Snapshot{}, nil, fmt.Errorf("%w: invalid label", ErrInvalidInput)
	}
	if req.Duration < MinDuration || req.Duration > MaxDuration {
		return Snapshot{}, nil, fmt.Errorf("%w: duration must be between %s and %s", ErrInvalidInput, MinDuration, MaxDuration)
	}
	if len(req.WakeOn) > MaxEventIDs {
		return Snapshot{}, nil, fmt.Errorf("%w: at most %d wake_on events allowed", ErrInvalidInput, MaxEventIDs)
	}
	wakeOn := make([]string, 0, len(req.WakeOn))
	seen := make(map[string]struct{}, len(req.WakeOn))
	for _, ev := range req.WakeOn {
		if !validID(ev) {
			return Snapshot{}, nil, fmt.Errorf("%w: invalid wake_on event id", ErrInvalidInput)
		}
		if _, dup := seen[ev]; dup {
			continue
		}
		seen[ev] = struct{}{}
		wakeOn = append(wakeOn, ev)
	}
	sort.Strings(wakeOn)

	id, err := newWaitID()
	if err != nil {
		return Snapshot{}, nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock()
	b.expireDueLocked(now)

	tenantMap := b.byTenant[req.Tenant]
	activeCount := 0
	for _, e := range tenantMap {
		if e.snap.Reason == ReasonActive {
			activeCount++
		}
	}
	if activeCount >= b.maxActive {
		return Snapshot{}, nil, fmt.Errorf("%w: max %d active timers per tenant", ErrLimitExceeded, b.maxActive)
	}
	if b.spentBudget[req.Tenant]+req.Duration > b.totalBudget {
		return Snapshot{}, nil, fmt.Errorf("%w: tenant wait budget %s exceeded", ErrLimitExceeded, b.totalBudget)
	}

	e := &entry{
		snap: Snapshot{
			ID:        id,
			Tenant:    req.Tenant,
			Label:     label,
			WakeOn:    wakeOn,
			CreatedAt: now,
			ExpiresAt: now.Add(req.Duration),
			Reason:    ReasonActive,
		},
		done: make(chan struct{}),
	}
	if tenantMap == nil {
		tenantMap = make(map[string]*entry)
		b.byTenant[req.Tenant] = tenantMap
	}
	tenantMap[id] = e
	b.entries[id] = e
	b.spentBudget[req.Tenant] += req.Duration

	if b.useRealTimers {
		e.timer = time.AfterFunc(req.Duration, func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.resolveLocked(e, ReasonTimer, "", b.clock())
		})
	}
	return cloneSnap(e.snap), e.done, nil
}

// Get returns a snapshot of a wait timer owned by tenant, or ErrNotFound.
func (b *Board) Get(tenant, waitID string) (Snapshot, error) {
	if !validID(tenant) || !validID(waitID) {
		return Snapshot{}, ErrNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireDueLocked(b.clock())
	e := b.lookupTenantLocked(tenant, waitID)
	if e == nil {
		return Snapshot{}, ErrNotFound
	}
	return cloneSnap(e.snap), nil
}

// Cancel cancels an active wait timer owned by tenant and wakes waiters immediately.
func (b *Board) Cancel(tenant, waitID string) (Snapshot, error) {
	if !validID(tenant) || !validID(waitID) {
		return Snapshot{}, ErrNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	b.expireDueLocked(now)
	e := b.lookupTenantLocked(tenant, waitID)
	if e == nil {
		return Snapshot{}, ErrNotFound
	}
	b.resolveLocked(e, ReasonCancelled, "", now)
	return cloneSnap(e.snap), nil
}

// ResolveEvent wakes every active timer for tenant subscribed to eventID.
func (b *Board) ResolveEvent(tenant, eventID string) ([]Snapshot, error) {
	if !validID(tenant) || !validID(eventID) {
		return nil, fmt.Errorf("%w: invalid tenant or event id", ErrInvalidInput)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	b.expireDueLocked(now)
	tenantMap := b.byTenant[tenant]
	if len(tenantMap) == 0 {
		return nil, nil
	}
	var woken []Snapshot
	for _, e := range tenantMap {
		if e.snap.Reason != ReasonActive {
			continue
		}
		for _, sub := range e.snap.WakeOn {
			if sub == eventID {
				b.resolveLocked(e, ReasonEvent, eventID, now)
				woken = append(woken, cloneSnap(e.snap))
				break
			}
		}
	}
	sort.Slice(woken, func(i, j int) bool { return woken[i].ID < woken[j].ID })
	return woken, nil
}

// List returns all timers owned by tenant sorted by creation time then ID.
func (b *Board) List(tenant string) []Snapshot {
	if !validID(tenant) {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireDueLocked(b.clock())
	tenantMap := b.byTenant[tenant]
	out := make([]Snapshot, 0, len(tenantMap))
	for _, e := range tenantMap {
		out = append(out, cloneSnap(e.snap))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ReadyTasks filters candidate tasks to those not blocked by any active wait timer owned by tenant.
// Unknown or cross-tenant blocker IDs are treated as unresolved (fail-closed) when non-empty.
func (b *Board) ReadyTasks(tenant string, tasks []Task) []Task {
	if !validID(tenant) {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireDueLocked(b.clock())
	tenantMap := b.byTenant[tenant]
	ready := make([]Task, 0, len(tasks))
	for _, t := range tasks {
		blocked := false
		for _, wid := range t.BlockedBy {
			e, ok := tenantMap[wid]
			if !ok || e.snap.Reason == ReasonActive {
				blocked = true
				break
			}
		}
		if !blocked {
			ready = append(ready, t)
		}
	}
	return ready
}

// Close cancels all active timers and releases underlying OS timers.
func (b *Board) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	for _, e := range b.entries {
		b.resolveLocked(e, ReasonCancelled, "", now)
	}
	clear(b.dagsByTenant)
}

func (b *Board) lookupTenantLocked(tenant, waitID string) *entry {
	tenantMap := b.byTenant[tenant]
	if tenantMap == nil {
		return nil
	}
	return tenantMap[waitID]
}

func (b *Board) expireDueLocked(now time.Time) {
	for _, e := range b.entries {
		if e.snap.Reason == ReasonActive && !now.Before(e.snap.ExpiresAt) {
			b.resolveLocked(e, ReasonTimer, "", now)
		}
	}
}

func (b *Board) resolveLocked(e *entry, reason Reason, eventID string, now time.Time) {
	if e.snap.Reason != ReasonActive {
		return
	}
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.snap.Reason = reason
	e.snap.EventID = eventID
	e.snap.ResolvedAt = now
	close(e.done)
}

func cloneSnap(s Snapshot) Snapshot {
	cp := s
	if len(s.WakeOn) > 0 {
		cp.WakeOn = append([]string(nil), s.WakeOn...)
	}
	return cp
}
