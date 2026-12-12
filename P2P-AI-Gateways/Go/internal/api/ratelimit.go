package api

// ratelimit.go -- (moved from package gateway by ADR-051 R-3 step 5, 2026-12-12; core.go limiter types plus bounded_state.go; no behaviour change) token bucket, keyed rate limiter, auth-failure lockout and the bounded-map helpers behind them. Was: helpers for bounded maps that hold security state (rate limits, lockouts, pacing, quotas):
// ADR-053 step 4, the Go side of findings P7-S1..S3 (built in TypeScript on 2026-12-03).
//
// Rule (ADR-053): a bounded map of rate, pacing or quota state may EVICT entries that no longer matter, or the
// least recently used ones, and may REFUSE new keys (fail closed). It may never CLEAR, because a clear lets one
// client that sprays fresh keys (addresses) reset every other client's budget or lockout at once.
//
// Inputs / trust boundaries: map keys are derived from client addresses (attacker-chosen within the address
// space they control). Nothing here reads request data directly.
//
// Security:
//   - EvictOldest drops only the least recently used share of a full map (CWE-770 memory bound kept, NIST SC-5
//     availability kept, no global reset; NIST AC-7 lockouts survive floods).
//   - RateKey counts an IPv6 address by its /64, so one subscriber or VPS (2^64 addresses) is one source for
//     per-source limits and lockouts, as in the TypeScript directory's RateKey (CWE-770, NIST SC-5). Exact-address
//     checks (own-address, allow-lists, logs) keep using the full address.
//   - Eviction runs only when a map is full and removes 1/evictShare of it at once, so its O(n log n) cost is paid
//     at most once per n/evictShare new keys (amortised O(log n) per insert; no CPU amplification, CWE-400).
// Dependencies: Go standard library only (math, net/netip, sort, sync). First slice of internal/api (PRC-F-28c): the
// caller-facing rate-limit and lockout controls, with no dependency on Server, Registry or Config.

import (
	"math"
	"net/netip"
	"sort"
	"sync"
)

// Clock returns monotonic seconds; injected so tests control time (same type as gateway.Clock, which aliases this).
type Clock func() float64

// ---- token bucket / limiter

// TokenBucket is a classic refilling bucket.
type TokenBucket struct {
	rate, burst, tokens, last float64
	clock                     Clock
}

func NewBucket(rate, burst float64, clock Clock) *TokenBucket {
	return &TokenBucket{rate: rate, burst: burst, tokens: burst, last: clock(), clock: clock}
}

// Allow takes one token; returns retry-after seconds when denied.
func (b *TokenBucket) Allow() (bool, float64) {
	now := b.clock()
	b.tokens = math.Min(b.burst, b.tokens+(now-b.last)*b.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	if b.rate > 0 {
		return false, (1 - b.tokens) / b.rate
	}
	return false, 3600
}

// RateLimiter holds keyed buckets with bounded memory (CWE-400).
type RateLimiter struct {
	mu          sync.Mutex
	rate, burst float64
	clock       Clock
	maxKeys     int
	buckets     map[string]*TokenBucket
}

func NewRateLimiter(rate, burst float64, clock Clock, maxKeys int) *RateLimiter {
	return &RateLimiter{rate: rate, burst: burst, clock: clock, maxKeys: maxKeys, buckets: map[string]*TokenBucket{}}
}

// Allow checks key; rate/burst <=0 mean defaults.
func (r *RateLimiter) Allow(key string, rate, burst float64) (bool, float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.buckets[key]
	if b == nil {
		if len(r.buckets) >= r.maxKeys {
			now := r.clock()
			for k, v := range r.buckets {
				if v.tokens+(now-v.last)*v.rate >= v.burst {
					delete(r.buckets, k)
				}
			}
			if len(r.buckets) >= r.maxKeys {
				// SECURITY (ADR-053, CWE-770, NIST SC-5): evict the least recently used buckets, never clear them
				// all; a clear let one client spraying fresh keys reset every other client's limit at once.
				EvictOldest(r.buckets, func(b *TokenBucket) float64 { return b.last })
			}
		}
		if rate <= 0 {
			rate, burst = r.rate, r.burst
		}
		b = NewBucket(rate, burst, r.clock)
		r.buckets[key] = b
	}
	return b.Allow()
}

// Size reports tracked keys.
func (r *RateLimiter) Size() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.buckets) }

// AuthFailTracker locks an IP out after repeated auth failures (CWE-307).
type AuthFailTracker struct {
	mu              sync.Mutex
	limit           int
	window, lockout float64
	clock           Clock
	fails           map[string][]float64
	locked          map[string]float64
}

func NewAuthFailTracker(limit int, window, lockout float64, clock Clock) *AuthFailTracker {
	return &AuthFailTracker{limit: limit, window: window, lockout: lockout, clock: clock, fails: map[string][]float64{}, locked: map[string]float64{}}
}

// MaxAuthFailKeys bounds each AuthFailTracker map (failure windows and lockouts) (CWE-770).
const MaxAuthFailKeys = 50000

// LockedFor returns the seconds ip is still locked out, or 0.
// ip: a client address; it is counted by RateKey (an IPv6 /64 is one source, ADR-053 rule 2).
func (a *AuthFailTracker) LockedFor(ip string) float64 {
	ip = RateKey(ip) // SECURITY: one /64 cannot dodge a lockout by changing its low 64 bits (NIST AC-7)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock()
	if u, ok := a.locked[ip]; ok {
		if u > now {
			return u - now
		}
		delete(a.locked, ip)
	}
	return 0
}

// Failure counts one failed authentication from ip and locks it out after limit failures inside window.
// ip: a client address, counted by RateKey.
// Security: CWE-307 / NIST AC-7 lockout. Both maps are bounded (CWE-770) by evicting stale entries first and then
// the least recently used ones (ADR-053); they are never cleared, so a flood of fresh addresses cannot wipe the
// failure counts or lockouts of an address that is guessing keys.
func (a *AuthFailTracker) Failure(ip string) {
	ip = RateKey(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock()
	if _, known := a.fails[ip]; !known && len(a.fails) >= MaxAuthFailKeys {
		for k, ts := range a.fails { // windows that ended no longer matter
			if len(ts) == 0 || now-ts[len(ts)-1] >= a.window {
				delete(a.fails, k)
			}
		}
		if len(a.fails) >= MaxAuthFailKeys {
			EvictOldest(a.fails, func(ts []float64) float64 {
				if len(ts) == 0 {
					return math.Inf(-1)
				}
				return ts[len(ts)-1]
			})
		}
	}
	var keep []float64
	for _, t := range a.fails[ip] {
		if now-t < a.window {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	a.fails[ip] = keep
	if len(keep) >= a.limit {
		if _, known := a.locked[ip]; !known && len(a.locked) >= MaxAuthFailKeys {
			for k, until := range a.locked { // expired lockouts first
				if until <= now {
					delete(a.locked, k)
				}
			}
			if len(a.locked) >= MaxAuthFailKeys {
				// SECURITY (ADR-053): the lockouts that end soonest go first; the rest stay in force.
				EvictOldest(a.locked, func(until float64) float64 { return until })
			}
		}
		a.locked[ip] = now + a.lockout
		delete(a.fails, ip)
	}
}

// Success forgets ip's failure count after a good authentication (counted by RateKey). Lockouts stay.
func (a *AuthFailTracker) Success(ip string) {
	ip = RateKey(ip)
	a.mu.Lock()
	delete(a.fails, ip)
	a.mu.Unlock()
}

// evictShare is the part of a full map that EvictOldest frees in one go (1/8).
const evictShare = 8

// EvictOldest removes the least recently used 1/evictShare of m (at least one entry), judged by lastUse.
// m: the full map; lastUse: returns an entry's last-use time in any monotonic unit (bigger = more recent).
// Returns how many entries were removed. Caller holds the map's lock.
// Security: ADR-053 -- evicts the stalest entries only; the most recently active clients keep their state.
func EvictOldest[K comparable, V any](m map[K]V, lastUse func(V) float64) int {
	n := len(m) / evictShare
	if n < 1 {
		n = 1
	}
	if len(m) == 0 {
		return 0
	}
	ages := make([]float64, 0, len(m))
	for _, v := range m {
		ages = append(ages, lastUse(v))
	}
	sort.Float64s(ages)
	cutoff := ages[n-1] // the n-th smallest last-use time
	removed := 0
	for k, v := range m {
		// Ties at the cutoff are removed only until n entries are gone, so the share stays bounded.
		if removed < n && lastUse(v) <= cutoff {
			delete(m, k)
			removed++
		}
	}
	return removed
}

// RateKey is the key per-source limits and lockouts count against.
// ip: a client address as clientIP returns it. Returns an IPv4 address unchanged; for IPv6, its /64 prefix in
// canonical form ("2001:db8:1:2::/64"); anything that is not an address unchanged (it then only ever matches itself).
// Security: see the file header (ADR-053 rule 2).
func RateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("") // SECURITY: a zone must not make one host look like many (CWE-770)
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// Sizes reports how many addresses have failure windows and lockouts (for tests and metrics; never the addresses).
func (a *AuthFailTracker) Sizes() (fails, locked int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.fails), len(a.locked)
}
