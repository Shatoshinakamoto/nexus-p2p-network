// =============================================================================
// File: P2P-AI-Gateways/Go/internal/evalcache/cache.go
// Purpose: Content-addressed SHA-256 pure evaluation/build/AST result cache
//          (Unison / blood check pattern, 7K14OLdGvu8) so identical verified
//          inputs never re-run unnecessarily across sessions or peers.
// Security:
//   - CWE-639: entries are isolated per tenant key hash.
//   - CWE-345: digests are re-verified on Put and Get (fail-closed on tampering).
//   - CWE-400: bounded MaxEntries (2048), MaxValueBytes (64 KiB), and TTL.
// =============================================================================

package evalcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	// MaxEntries bounds in-memory cache capacity (CWE-400).
	MaxEntries = 2048
	// MaxValueBytes caps one cached payload (64 KiB).
	MaxValueBytes = 64 << 10
	// DefaultTTL bounds entry staleness.
	DefaultTTL = 30 * time.Minute
)

var (
	// ErrInvalidEntry is returned for oversized payloads or empty keys.
	ErrInvalidEntry = errors.New("evalcache: invalid cache entry")
	// ErrIntegrity indicates a payload failed SHA-256 verification.
	ErrIntegrity = errors.New("evalcache: payload digest mismatch")
)

type entry struct {
	payload   []byte
	digestHex string
	expiresAt time.Time
}

// Cache is a thread-safe tenant-scoped content-addressed cache.
type Cache struct {
	mu      sync.Mutex
	maxSize int
	ttl     time.Duration
	nowFn   func() time.Time
	items   map[string]entry
	order   []string
}

// Options configures a Cache.
type Options struct {
	MaxEntries int
	TTL        time.Duration
	Now        func() time.Time
}

// New constructs a bounded content-addressed Cache.
func New(opts Options) *Cache {
	maxSize := opts.MaxEntries
	if maxSize <= 0 || maxSize > MaxEntries {
		maxSize = MaxEntries
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Cache{
		maxSize: maxSize,
		ttl:     ttl,
		nowFn:   nowFn,
		items:   make(map[string]entry),
		order:   make([]string, 0),
	}
}

// ContentKey computes the deterministic SHA-256 hex digest of pure task inputs.
func ContentKey(tenant string, inputBytes []byte) string {
	h := sha256.New()
	h.Write([]byte("NEXUS-EVAL-CACHE-V1\n"))
	h.Write([]byte(tenant))
	h.Write([]byte("\n"))
	h.Write(inputBytes)
	return hex.EncodeToString(h.Sum(nil))
}

func payloadDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Put stores a copy of payload keyed by tenant + pure input bytes, returning the key.
func (c *Cache) Put(tenant string, inputBytes, payload []byte) (string, error) {
	if tenant == "" || len(payload) > MaxValueBytes {
		return "", ErrInvalidEntry
	}
	key := ContentKey(tenant, inputBytes)
	copied := append([]byte(nil), payload...)
	dig := payloadDigest(copied)

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.items[key]; !exists {
		for len(c.items) >= c.maxSize && len(c.order) > 0 {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.items, oldest)
		}
		c.order = append(c.order, key)
	}
	c.items[key] = entry{
		payload:   copied,
		digestHex: dig,
		expiresAt: c.nowFn().Add(c.ttl),
	}
	return key, nil
}

// Get retrieves a verified copy if present, unexpired, and digest-intact.
func (c *Cache) Get(tenant string, inputBytes []byte) ([]byte, bool, error) {
	if tenant == "" {
		return nil, false, ErrInvalidEntry
	}
	key := ContentKey(tenant, inputBytes)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok {
		return nil, false, nil
	}
	if !c.nowFn().Before(e.expiresAt) {
		delete(c.items, key)
		return nil, false, nil
	}
	if payloadDigest(e.payload) != e.digestHex {
		delete(c.items, key)
		return nil, false, ErrIntegrity
	}
	return append([]byte(nil), e.payload...), true, nil
}
