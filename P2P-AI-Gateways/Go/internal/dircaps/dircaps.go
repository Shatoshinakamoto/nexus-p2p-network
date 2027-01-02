// =============================================================================
// File: P2P-AI-Gateways/Go/internal/dircaps/dircaps.go
// Purpose: NR-17 per-operator and per-address directory listing caps backed by
//          bounded O(1) LRU maps to prevent unbounded memory growth, plus an
//          opt-in rate-limit on/off switch.
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidConfig, ErrInvalidIdentity, ErrCapExceeded
//   - provide: Config, DefaultConfig, ParseRateLimitsSwitch, Stats, Tracker,
//              New, Check, Admit, Release, Reset
//
// Security:
//   - CWE-20: rejects blank, oversized, or control-character identities;
//     canonicalizes IP/host:port strings so IPv4-mapped IPv6 and source port
//     churn cannot bypass per-address caps.
//   - CWE-400: enforces MaxPerOperator (default 3), MaxOrchPerOperator
//     (default 1), MaxPerAddr (default 5), and strict LRU entry ceiling
//     (MaxEntries <= 65536).
//   - NR-17: RateLimitsEnabled defaults to true (fail closed); disabling limits
//     requires an explicit opt-in switch (off/false/0/no).
// =============================================================================

package dircaps

import (
	"container/list"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

const (
	// DefaultMaxPerOperator matches NR-17 (DIRECTORY_MAX_PER_OPERATOR=3).
	DefaultMaxPerOperator = 3
	// DefaultMaxOrchPerOperator matches NR-17 (DIRECTORY_MAX_ORCH_PER_OPERATOR=1).
	DefaultMaxOrchPerOperator = 1
	// DefaultMaxPerAddr matches the NR-17 Private compose default (5 per address).
	DefaultMaxPerAddr = 5
	// DefaultMaxEntries bounds entries tracked in each LRU map (CWE-400).
	DefaultMaxEntries = 4096
	// MaxAllowedEntries is the hard upper bound on LRU map capacity (CWE-400).
	MaxAllowedEntries = 65536
	// MaxIdentityBytes bounds operator and address key lengths (CWE-20).
	MaxIdentityBytes = 256
)

var (
	// ErrInvalidConfig is returned for invalid caps, LRU bounds, or switch strings.
	ErrInvalidConfig = errors.New("dircaps: invalid configuration")
	// ErrInvalidIdentity is returned for blank, oversized, or malformed identities.
	ErrInvalidIdentity = errors.New("dircaps: invalid operator or address")
	// ErrCapExceeded is returned when an operator, orchestrator, or address cap is hit.
	ErrCapExceeded = errors.New("dircaps: admission cap exceeded")
)

// Config governs NR-17 directory caps and bounded LRU storage.
type Config struct {
	MaxPerOperator     int
	MaxOrchPerOperator int
	MaxPerAddr         int
	MaxEntries         int
	RateLimitsEnabled  bool
}

// DefaultConfig returns NR-17 defaults with rate limits enabled (fail closed).
func DefaultConfig() Config {
	return Config{
		MaxPerOperator:     DefaultMaxPerOperator,
		MaxOrchPerOperator: DefaultMaxOrchPerOperator,
		MaxPerAddr:         DefaultMaxPerAddr,
		MaxEntries:         DefaultMaxEntries,
		RateLimitsEnabled:  true,
	}
}

// ParseRateLimitsSwitch parses an NR-17 DIRECTORY_RATE_LIMITS switch value.
// Empty string defaults to true (limits enabled); invalid values fail closed.
func ParseRateLimitsSwitch(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "on", "true", "1", "yes":
		return true, nil
	case "off", "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%w: rate limit switch must be on/off/true/false/1/0", ErrInvalidConfig)
	}
}

// Stats reports current bounded LRU occupancy and eviction counts.
type Stats struct {
	OperatorEntries   int
	AddrEntries       int
	EvictedOperators  uint64
	EvictedAddrs      uint64
	MaxEntries        int
	RateLimitsEnabled bool
}

type operatorCounts struct {
	total int
	orch  int
}

type addrCounts struct {
	total int
}

type lruItem[V any] struct {
	key string
	val V
}

type boundedLRU[V any] struct {
	cap       int
	items     map[string]*list.Element
	order     *list.List
	evictions uint64
}

func newBoundedLRU[V any](capacity int) *boundedLRU[V] {
	return &boundedLRU[V]{
		cap:   capacity,
		items: make(map[string]*list.Element),
		order: list.New(),
	}
}

func (c *boundedLRU[V]) peek(key string) (V, bool) {
	el, ok := c.items[key]
	if !ok {
		var zero V
		return zero, false
	}
	return el.Value.(*lruItem[V]).val, true
}

func (c *boundedLRU[V]) set(key string, val V) {
	if el, ok := c.items[key]; ok {
		el.Value.(*lruItem[V]).val = val
		c.order.MoveToFront(el)
		return
	}
	for len(c.items) >= c.cap && c.order.Len() > 0 {
		back := c.order.Back()
		c.order.Remove(back)
		old := back.Value.(*lruItem[V])
		delete(c.items, old.key)
		c.evictions++
	}
	el := c.order.PushFront(&lruItem[V]{key: key, val: val})
	c.items[key] = el
}

func (c *boundedLRU[V]) remove(key string) {
	el, ok := c.items[key]
	if !ok {
		return
	}
	c.order.Remove(el)
	delete(c.items, key)
}

func (c *boundedLRU[V]) clear() {
	c.items = make(map[string]*list.Element)
	c.order.Init()
	c.evictions = 0
}

// Tracker enforces NR-17 per-operator and per-address caps with bounded LRU memory.
type Tracker struct {
	mu    sync.Mutex
	cfg   Config
	ops   *boundedLRU[operatorCounts]
	addrs *boundedLRU[addrCounts]
}

// New constructs a validated Tracker. Negative caps or out-of-range MaxEntries fail closed.
func New(cfg Config) (*Tracker, error) {
	if cfg.MaxPerOperator < 0 || cfg.MaxOrchPerOperator < 0 || cfg.MaxPerAddr < 0 {
		return nil, fmt.Errorf("%w: caps must be >= 0", ErrInvalidConfig)
	}
	if cfg.MaxEntries < 1 || cfg.MaxEntries > MaxAllowedEntries {
		return nil, fmt.Errorf("%w: MaxEntries must be in 1..%d", ErrInvalidConfig, MaxAllowedEntries)
	}
	return &Tracker{
		cfg:   cfg,
		ops:   newBoundedLRU[operatorCounts](cfg.MaxEntries),
		addrs: newBoundedLRU[addrCounts](cfg.MaxEntries),
	}, nil
}

func validatePrintableToken(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > MaxIdentityBytes {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", false
		}
	}
	return s, true
}

func normalizeAddr(raw string) (string, bool) {
	s, ok := validatePrintableToken(raw)
	if !ok {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	return strings.ToLower(s), true
}

func (t *Tracker) checkLocked(opKey, addrKey string, isOrch bool) error {
	if !t.cfg.RateLimitsEnabled {
		return nil
	}
	op, _ := t.ops.peek(opKey)
	if op.total >= t.cfg.MaxPerOperator {
		return fmt.Errorf("%w: operator limit %d reached", ErrCapExceeded, t.cfg.MaxPerOperator)
	}
	if isOrch && op.orch >= t.cfg.MaxOrchPerOperator {
		return fmt.Errorf("%w: operator orchestrator limit %d reached", ErrCapExceeded, t.cfg.MaxOrchPerOperator)
	}
	ad, _ := t.addrs.peek(addrKey)
	if ad.total >= t.cfg.MaxPerAddr {
		return fmt.Errorf("%w: address limit %d reached", ErrCapExceeded, t.cfg.MaxPerAddr)
	}
	return nil
}

// Check evaluates whether admitting one more entry would succeed without mutating counts.
func (t *Tracker) Check(operator, addr string, isOrch bool) error {
	opKey, ok := validatePrintableToken(operator)
	if !ok {
		return fmt.Errorf("%w: invalid operator", ErrInvalidIdentity)
	}
	addrKey, ok := normalizeAddr(addr)
	if !ok {
		return fmt.Errorf("%w: invalid address", ErrInvalidIdentity)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checkLocked(opKey, addrKey, isOrch)
}

// Admit validates identities, checks caps (when enabled), and atomically records usage.
// When RateLimitsEnabled is false, identity validation still runs and no limits block admission.
// If the LRU reaches MaxEntries for a new key, the least-recently-used idle entry is evicted
// so memory stays strictly bounded against cardinality floods (CWE-400).
func (t *Tracker) Admit(operator, addr string, isOrch bool) error {
	opKey, ok := validatePrintableToken(operator)
	if !ok {
		return fmt.Errorf("%w: invalid operator", ErrInvalidIdentity)
	}
	addrKey, ok := normalizeAddr(addr)
	if !ok {
		return fmt.Errorf("%w: invalid address", ErrInvalidIdentity)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cfg.RateLimitsEnabled {
		return nil
	}
	if err := t.checkLocked(opKey, addrKey, isOrch); err != nil {
		return err
	}
	op, _ := t.ops.peek(opKey)
	op.total++
	if isOrch {
		op.orch++
	}
	t.ops.set(opKey, op)

	ad, _ := t.addrs.peek(addrKey)
	ad.total++
	t.addrs.set(addrKey, ad)
	return nil
}

// Release decrements active counts for an operator and address, pruning zeroed entries.
func (t *Tracker) Release(operator, addr string, isOrch bool) {
	opKey, ok := validatePrintableToken(operator)
	if !ok {
		return
	}
	addrKey, ok := normalizeAddr(addr)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if op, exists := t.ops.peek(opKey); exists {
		if op.total > 0 {
			op.total--
		}
		if isOrch && op.orch > 0 {
			op.orch--
		}
		if op.total == 0 {
			t.ops.remove(opKey)
		} else {
			t.ops.set(opKey, op)
		}
	}
	if ad, exists := t.addrs.peek(addrKey); exists {
		if ad.total > 0 {
			ad.total--
		}
		if ad.total == 0 {
			t.addrs.remove(addrKey)
		} else {
			t.addrs.set(addrKey, ad)
		}
	}
}

// Stats returns a point-in-time snapshot of LRU sizes and evictions.
func (t *Tracker) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stats{
		OperatorEntries:   len(t.ops.items),
		AddrEntries:       len(t.addrs.items),
		EvictedOperators:  t.ops.evictions,
		EvictedAddrs:      t.addrs.evictions,
		MaxEntries:        t.cfg.MaxEntries,
		RateLimitsEnabled: t.cfg.RateLimitsEnabled,
	}
}

// Reset clears all tracked counts and eviction counters.
func (t *Tracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ops.clear()
	t.addrs.clear()
}
