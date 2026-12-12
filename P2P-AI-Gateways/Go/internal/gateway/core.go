// core.go: rate limiting, keys, metering, compression, registry, validation, signing.
// Controls: CWE-770 (buckets/caps), CWE-307 (lockout), CWE-918 (SSRF), CWE-208 (constant-time), NIST SC-5, IA-5.
// Trust levels (key min_trust, node level) are defined in trust.go; this file stores them.
package gateway

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Clock returns seconds (monotonic-ish); injectable for tests.
type Clock func() float64

var start = time.Now()

// MonoClock is the default clock.
func MonoClock() float64 { return time.Since(start).Seconds() }

// Map is a JSON object.
type Map = map[string]any

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // CSPRNG failure is unrecoverable
	}
	return hex.EncodeToString(b)
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// SafeEqual compares secrets in constant time (hashing equalises length).
func SafeEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// EstimateTokens is ceil(len/4).
func EstimateTokens(s string) int { return (len(s) + 3) / 4 }

// MonthKey is the UTC YYYY-MM period.
func MonthKey() string { return time.Now().UTC().Format("2006-01") }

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
				evictOldest(r.buckets, func(b *TokenBucket) float64 { return b.last })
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

// maxAuthFailKeys bounds each AuthFailTracker map (failure windows and lockouts) (CWE-770).
const maxAuthFailKeys = 50000

// LockedFor returns the seconds ip is still locked out, or 0.
// ip: a client address; it is counted by rateKey (an IPv6 /64 is one source, ADR-053 rule 2).
func (a *AuthFailTracker) LockedFor(ip string) float64 {
	ip = rateKey(ip) // SECURITY: one /64 cannot dodge a lockout by changing its low 64 bits (NIST AC-7)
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
// ip: a client address, counted by rateKey.
// Security: CWE-307 / NIST AC-7 lockout. Both maps are bounded (CWE-770) by evicting stale entries first and then
// the least recently used ones (ADR-053); they are never cleared, so a flood of fresh addresses cannot wipe the
// failure counts or lockouts of an address that is guessing keys.
func (a *AuthFailTracker) Failure(ip string) {
	ip = rateKey(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock()
	if _, known := a.fails[ip]; !known && len(a.fails) >= maxAuthFailKeys {
		for k, ts := range a.fails { // windows that ended no longer matter
			if len(ts) == 0 || now-ts[len(ts)-1] >= a.window {
				delete(a.fails, k)
			}
		}
		if len(a.fails) >= maxAuthFailKeys {
			evictOldest(a.fails, func(ts []float64) float64 {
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
		if _, known := a.locked[ip]; !known && len(a.locked) >= maxAuthFailKeys {
			for k, until := range a.locked { // expired lockouts first
				if until <= now {
					delete(a.locked, k)
				}
			}
			if len(a.locked) >= maxAuthFailKeys {
				// SECURITY (ADR-053): the lockouts that end soonest go first; the rest stay in force.
				evictOldest(a.locked, func(until float64) float64 { return until })
			}
		}
		a.locked[ip] = now + a.lockout
		delete(a.fails, ip)
	}
}

// Success forgets ip's failure count after a good authentication (counted by rateKey). Lockouts stay.
func (a *AuthFailTracker) Success(ip string) {
	ip = rateKey(ip)
	a.mu.Lock()
	delete(a.fails, ip)
	a.mu.Unlock()
}

// ---- keys & metering

type APIKey struct {
	ID, Name, Role, Hash string
	MonthlyCap           *int64
	RPS                  *float64
	// Models, when not empty, is the allow-list of models this key may list and use
	// (model_scope.go). Empty means every model. Admin keys are never limited.
	Models []string `json:"Models,omitempty"`
	// MinTrust is the lowest node level this key's requests may use ("private", "trusted" or
	// "public"; trust.go). Empty means GATEWAY_DEFAULT_MIN_TRUST. It is stored in the state
	// file and in Redis with the rest of the record; read it through KeyStore.TrustOf, which
	// also maps an unknown stored value to the default (never to public, CWE-1188).
	MinTrust string `json:"MinTrust,omitempty"`
	// Issuer is the id of the key_issuer key that created this user key, or empty (created by an
	// admin). A key_issuer key may delete only keys whose Issuer is its own id (key_issuer.go).
	Issuer string `json:"Issuer,omitempty"`
}

type Usage struct {
	Prompt   int64 `json:"prompt_tokens"`
	Compl    int64 `json:"completion_tokens"`
	Requests int64 `json:"requests"`
}

// KeyStore keeps only SHA-256 key hashes (CWE-256) and monthly usage.
type KeyStore struct {
	mu         sync.Mutex
	keys       map[string]*APIKey
	byHash     map[string]string
	usage      map[string]map[string]*Usage
	defaultCap int64
	stateFile  string
	dirty      bool
	// loadErr is set when GATEWAY_STATE_FILE exists but cannot be read or parsed. The
	// gateway then refuses to start (New sets initErr) instead of running without the keys
	// and overwriting the file on the next save.
	loadErr error
	// saveFailing remembers that the last save failed, so the failure is logged once per
	// streak rather than on every maintenance tick.
	saveFailing bool
	// saveMu serialises Save calls. Without it, the shutdown save could see "nothing to
	// save" while the maintenance loop was still writing, and the process could exit
	// before that write finished.
	saveMu sync.Mutex
	// shared, when set (GATEWAY_REDIS_URL), is the source of truth for keys and usage so
	// every replica authenticates and meters the same way. admin-root always stays local:
	// it is derived from GATEWAY_ADMIN_KEY and never written to Redis.
	shared *SharedState
	// defaultMinTrust (GATEWAY_DEFAULT_MIN_TRUST) is the level of keys without their own
	// min_trust, including admin-root. NewKeyStore sets trusted; New applies the setting.
	defaultMinTrust Trust
	// hist counts finished requests per hour for the admin usage charts (admin_observe.go); nil = off.
	hist *usageHistory
}

// SetDefaultMinTrust sets the level used by keys without their own min_trust.
func (k *KeyStore) SetDefaultMinTrust(t Trust) {
	k.mu.Lock()
	k.defaultMinTrust = t
	k.mu.Unlock()
}

// TrustOf is the lowest node level key's requests may use: its stored min_trust when that
// is a known level, else GATEWAY_DEFAULT_MIN_TRUST.
//
// SECURITY: a key written before trust levels existed, or a stored value that is not a known
// level (damaged or hand-edited state file or Redis record), gets the operator's default,
// never "public" (CWE-1188). A nil key (an internal caller with no key) gets private, the
// strictest level (fail closed).
func (k *KeyStore) TrustOf(key *APIKey) Trust {
	if key == nil {
		return TrustPrivate
	}
	if t, ok := ParseTrust(key.MinTrust); ok {
		return t
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.defaultMinTrust
}

// AttachShared switches the store to Redis-backed keys and usage and imports any keys
// from the local state file that Redis does not have yet (Redis wins on conflict).
func (k *KeyStore) AttachShared(s *SharedState) error {
	k.mu.Lock()
	local := make([]*APIKey, 0, len(k.keys))
	for id, key := range k.keys {
		if id != "admin-root" {
			local = append(local, key)
		}
	}
	k.mu.Unlock()
	for _, key := range local {
		if err := s.PutKey(key, true); err != nil {
			return fmt.Errorf("importing local keys into Redis: %v", sanitizeRedisErr(err))
		}
	}
	k.mu.Lock()
	k.shared = s
	k.mu.Unlock()
	return nil
}

// lookup returns a key by ID from the shared store or the local map.
func (k *KeyStore) lookup(id string) *APIKey {
	k.mu.Lock()
	s, root := k.shared, k.keys["admin-root"]
	local := k.keys[id]
	k.mu.Unlock()
	if id == "admin-root" || s == nil {
		if id == "admin-root" {
			return root
		}
		return local
	}
	key, err := s.GetKey(id)
	if err != nil {
		log.Printf("gateway: shared key lookup failed (%s)", sanitizeRedisErr(err))
		return nil
	}
	return key
}

var nameRe = regexp.MustCompile(`^[\w .@-]{1,64}$`)

func NewKeyStore(adminKey string, defaultCap int64, stateFile string) *KeyStore {
	k := &KeyStore{keys: map[string]*APIKey{}, byHash: map[string]string{}, usage: map[string]map[string]*Usage{}, defaultCap: defaultCap, stateFile: stateFile,
		defaultMinTrust: TrustTrusted} // the documented default of GATEWAY_DEFAULT_MIN_TRUST
	root := &APIKey{ID: "admin-root", Name: "root", Role: "admin", Hash: sha256Hex([]byte(adminKey))}
	k.keys[root.ID], k.byHash[root.Hash] = root, root.ID
	k.loadErr = k.load()
	return k
}

// Create returns the key record and the secret (shown once). models is the key's model
// allow-list (nil or empty: every model); see model_scope.go. The key gets
// GATEWAY_DEFAULT_MIN_TRUST; CreateWithTrust sets another level.
func (k *KeyStore) Create(name, role string, cap *int64, rps *float64, models ...string) (*APIKey, string, error) {
	return k.CreateWithTrust(name, role, cap, rps, "", models...)
}

// CreateWithTrust is Create with the key's min_trust: "" for GATEWAY_DEFAULT_MIN_TRUST, or
// exactly "private", "trusted" or "public".
//
// SECURITY: the level is allow-listed (CWE-20). Only an admin reaches this (POST
// /v1/admin/keys), so only an admin can issue a key that may use public nodes (docs/
// public-network.md 2.3: the web app warns the user before it asks for one).
func (k *KeyStore) CreateWithTrust(name, role string, cap *int64, rps *float64, minTrust string, models ...string) (*APIKey, string, error) {
	return k.create("", name, role, cap, rps, minTrust, models...)
}

// CreateIssued creates a role "user" key on behalf of a key_issuer key and records issuer as
// its Issuer, so that issuer can later delete it and nothing else (key_issuer.go).
//
// SECURITY: the role is fixed to "user" here, not taken from the request, so a key_issuer key
// can never mint an admin, monitor or key_issuer key (CWE-269, NIST AC-6).
func (k *KeyStore) CreateIssued(issuer, name string, cap *int64, rps *float64, minTrust string, models ...string) (*APIKey, string, error) {
	if issuer == "" {
		return nil, "", errors.New("issuer required")
	}
	return k.create(issuer, name, "user", cap, rps, minTrust, models...)
}

// create is CreateWithTrust with the Issuer field (empty for keys an admin creates).
func (k *KeyStore) create(issuer, name, role string, cap *int64, rps *float64, minTrust string, models ...string) (*APIKey, string, error) {
	if minTrust != "" {
		if _, ok := ParseTrust(minTrust); !ok {
			return nil, "", errors.New("min_trust must be private, trusted or public")
		}
	}
	if role == "" {
		role = "user"
	}
	// monitor: GET on the four federation hub read routes only (federation_hub_clusters.go).
	// key_issuer: create user keys and delete the ones it created, nothing else (key_issuer.go).
	if !validRole(role) {
		return nil, "", errors.New("role must be user, admin, admin_observe, admin_propose, monitor or key_issuer")
	}
	if !nameRe.MatchString(name) {
		return nil, "", errors.New("invalid name")
	}
	// SECURITY: allow-list entries are validated like model names (CWE-20).
	if err := validModelScope(models); err != nil {
		return nil, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret := "p2p-" + base64.RawURLEncoding.EncodeToString(raw)
	h := sha256Hex([]byte(secret))
	key := &APIKey{ID: "k" + h[:10], Name: name, Role: role, Hash: h, RPS: rps, MinTrust: minTrust, Issuer: issuer}
	if len(models) > 0 {
		key.Models = append([]string{}, models...)
	}
	if role == "user" {
		c := k.defaultCap
		if cap != nil {
			c = *cap
		}
		key.MonthlyCap = &c
	}
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		// SECURITY: the key exists only once Redis has it; otherwise other replicas would
		// reject it and an operator could hand out a key that half works (fail closed).
		if err := s.PutKey(key, false); err != nil {
			return nil, "", fmt.Errorf("could not store key in shared state: %v", sanitizeRedisErr(err))
		}
	}
	k.mu.Lock()
	k.keys[key.ID], k.byHash[h] = key, key.ID
	k.dirty = true
	k.mu.Unlock()
	return key, secret, nil
}

// EnsureFromSecret returns the user key whose secret is secret, creating it with the default
// monthly cap when it does not exist yet. It is used for universal accounts (accounts_accept.go),
// where the secret is derived on this gateway from the account and never leaves it, so each
// account gets a stable key (caps, usage, projects) across restarts and replicas.
//
// SECURITY: the key is always role "user" with the default trust (never admin, CWE-269); the key id
// comes from the secret's digest like any key, so two replicas creating it at once write the same
// record. The secret must carry 256 bits of entropy (the caller derives it with HMAC-SHA-256).
func (k *KeyStore) EnsureFromSecret(name, secret string) (*APIKey, error) {
	if len(secret) < 40 {
		return nil, errors.New("derived secret too short")
	}
	if key := k.Authenticate(secret); key != nil {
		return key, nil
	}
	if !nameRe.MatchString(name) {
		return nil, errors.New("invalid name")
	}
	h := sha256Hex([]byte(secret))
	c := k.defaultCap
	key := &APIKey{ID: "k" + h[:10], Name: name, Role: "user", Hash: h, MonthlyCap: &c}
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		// Only if absent: another replica may have made it (and an admin may have changed its cap).
		if err := s.PutKey(key, true); err != nil {
			return nil, fmt.Errorf("could not store key in shared state: %v", sanitizeRedisErr(err))
		}
		if got := k.Authenticate(secret); got != nil {
			return got, nil
		}
		return nil, errors.New("shared key store did not keep the account key")
	}
	k.mu.Lock()
	if id, ok := k.byHash[h]; ok { // created meanwhile by another request
		existing := k.keys[id]
		k.mu.Unlock()
		return existing, nil
	}
	k.keys[key.ID], k.byHash[h] = key, key.ID
	k.dirty = true
	k.mu.Unlock()
	return key, nil
}

func (k *KeyStore) Delete(id string) bool {
	if id == "admin-root" {
		return false
	}
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		existed, err := s.DeleteKey(id)
		if err != nil {
			log.Printf("gateway: shared key delete failed (%s)", sanitizeRedisErr(err))
			return false
		}
		k.mu.Lock()
		if key := k.keys[id]; key != nil {
			delete(k.keys, id)
			delete(k.byHash, key.Hash)
			k.dirty = true
		}
		k.mu.Unlock()
		return existed
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	key := k.keys[id]
	if key == nil {
		return false
	}
	delete(k.keys, id)
	delete(k.byHash, key.Hash)
	k.dirty = true
	return true
}

// Errors of UpdateLimits; the admin route maps them to 404 and 400.
var (
	errKeyNotFound = errors.New("key not found")
	errKeyNotUser  = errors.New("only user keys have editable limits")
)

// UpdateLimits changes a user key's monthly token cap and its lowest node trust level, keeping its id, secret, name
// and usage (PATCH /v1/admin/keys/{id}, desktop app redesign R2).
//
//   - setCap false leaves the cap; with setCap true, cap nil means GATEWAY_DEFAULT_MONTHLY_TOKENS and otherwise the
//     value (checked >= 0 by the caller).
//   - minTrust nil leaves the level; "" means GATEWAY_DEFAULT_MIN_TRUST; otherwise exactly private, trusted or public.
//
// SECURITY: admin-only route; the level is allow-listed (CWE-20); admin and monitor keys and admin-root are refused,
// so this cannot change who is an administrator (NIST AC-6). With shared state the record is rewritten in Redis first
// and the local copy only after that succeeded (fail closed). The read-modify-write is not atomic across replicas:
// two admins editing the same key at the same moment keep the later write, which is acceptable for a manual,
// admin-only change.
func (k *KeyStore) UpdateLimits(id string, setCap bool, cap *int64, minTrust *string) (*APIKey, error) {
	if minTrust != nil && *minTrust != "" {
		if _, ok := ParseTrust(*minTrust); !ok {
			return nil, errors.New("min_trust must be private, trusted or public")
		}
	}
	if id == "admin-root" {
		return nil, errKeyNotUser
	}
	cur := k.lookup(id)
	if cur == nil {
		return nil, errKeyNotFound
	}
	if cur.Role != "user" {
		return nil, errKeyNotUser
	}
	next := *cur // a copy: readers holding the old record never see a half-changed one
	if setCap {
		c := k.defaultCap
		if cap != nil {
			c = *cap
		}
		next.MonthlyCap = &c
	}
	if minTrust != nil {
		next.MinTrust = *minTrust
	}
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		if err := s.PutKey(&next, false); err != nil {
			return nil, fmt.Errorf("could not store key in shared state: %v", sanitizeRedisErr(err))
		}
	}
	k.mu.Lock()
	if _, here := k.keys[id]; here || s == nil {
		k.keys[id] = &next
		k.dirty = true
	}
	k.mu.Unlock()
	return &next, nil
}

// Authenticate looks up by digest: no timing oracle on the secret.
func (k *KeyStore) Authenticate(token string) *APIKey {
	if token == "" {
		return nil
	}
	h := sha256Hex([]byte(token))
	k.mu.Lock()
	s := k.shared
	if id, ok := k.byHash[h]; ok && (s == nil || id == "admin-root") {
		key := k.keys[id]
		k.mu.Unlock()
		return key
	}
	k.mu.Unlock()
	if s == nil {
		return nil
	}
	// Shared mode: Redis is authoritative, so a key deleted on another replica stops
	// working here immediately. SECURITY: any Redis error denies the request (fail closed).
	key, err := s.KeyByDigest(h)
	if err != nil {
		log.Printf("gateway: shared key lookup failed (%s)", sanitizeRedisErr(err))
		return nil
	}
	return key
}

func (k *KeyStore) Record(id string, p, c int) { k.RecordModel(id, "", p, c) }

// RecordModel is Record that also counts the tokens for model in the hourly history (top models on the admin
// overview). An empty model counts for the key only.
func (k *KeyStore) RecordModel(id, model string, p, c int) {
	k.hist.add(id, model, p+c)
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		err := s.RecordUsage(id, MonthKey(), int64(p), int64(c))
		if err == nil {
			return
		}
		// Keep a local copy so the usage is at least visible on this replica and in its state file.
		log.Printf("gateway: shared usage write failed (%s), recorded locally", sanitizeRedisErr(err))
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.usage[id] == nil {
		k.usage[id] = map[string]*Usage{}
	}
	m := k.usage[id][MonthKey()]
	if m == nil {
		m = &Usage{}
		k.usage[id][MonthKey()] = m
	}
	m.Prompt += int64(p)
	m.Compl += int64(c)
	m.Requests++
	k.dirty = true
}

// Used returns this month's usage; in shared mode it falls back to local counters on a
// Redis error (reporting only; quota enforcement uses UsedChecked).
func (k *KeyStore) Used(id string) (p, c, req int64) {
	p, c, req, _ = k.UsedChecked(id)
	return
}

// UsedChecked is Used plus the shared-store error, so quota enforcement can fail closed.
func (k *KeyStore) UsedChecked(id string) (p, c, req int64, err error) {
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		if p, c, req, err = s.Usage(id, MonthKey()); err == nil {
			return
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if m := k.usage[id][MonthKey()]; m != nil {
		return m.Prompt, m.Compl, m.Requests, err
	}
	return 0, 0, 0, err
}

func (k *KeyStore) Report(id string) Map {
	key := k.lookup(id)
	if key == nil {
		return Map{"key_id": id, "error": "key not found"}
	}
	p, c, r := k.Used(id)
	out := Map{"key_id": id, "name": key.Name, "role": key.Role, "period": MonthKey(), "prompt_tokens": p,
		"completion_tokens": c, "total_tokens": p + c, "requests": r, "monthly_cap": nil, "remaining": nil}
	if key.Role != "admin" && key.MonthlyCap != nil {
		out["monthly_cap"] = *key.MonthlyCap
		rem := *key.MonthlyCap - (p + c)
		if rem < 0 {
			rem = 0
		}
		out["remaining"] = rem
	}
	return out
}

func (k *KeyStore) Public(key *APIKey) Map {
	m := Map{"id": key.ID, "name": key.Name, "role": key.Role, "monthly_cap": nil, "rps": nil}
	if key.MonthlyCap != nil {
		m["monthly_cap"] = *key.MonthlyCap
	}
	if key.RPS != nil {
		m["rps"] = *key.RPS
	}
	m["models"] = nil // nil: every model
	if len(key.Models) > 0 {
		m["models"] = append([]string{}, key.Models...)
	}
	m["min_trust"] = k.TrustOf(key).String() // the level in force, after defaulting
	if key.Issuer != "" {
		m["issuer"] = key.Issuer // the key_issuer key that created it
	}
	return m
}

// snapshot returns every key (shared store plus admin-root, or the local map) sorted by ID.
func (k *KeyStore) snapshot() []*APIKey {
	k.mu.Lock()
	s := k.shared
	keys := make([]*APIKey, 0, len(k.keys))
	if s == nil {
		for _, key := range k.keys {
			keys = append(keys, key)
		}
	} else {
		keys = append(keys, k.keys["admin-root"])
	}
	k.mu.Unlock()
	if s != nil {
		all, err := s.AllKeys()
		if err != nil {
			log.Printf("gateway: shared key list failed (%s)", sanitizeRedisErr(err))
		}
		keys = append(keys, all...)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
	return keys
}

func (k *KeyStore) List() []Map {
	out := []Map{}
	for _, key := range k.snapshot() {
		out = append(out, k.Public(key))
	}
	return out
}

func (k *KeyStore) IDs() []string {
	ids := []string{}
	for _, key := range k.snapshot() {
		ids = append(ids, key.ID)
	}
	return ids
}

type persisted struct {
	Keys  []*APIKey                    `json:"keys"`
	Usage map[string]map[string]*Usage `json:"usage"`
}

// maxStateFileBytes bounds how much of GATEWAY_STATE_FILE is read at start-up (CWE-400).
// A variable only so tests can lower it.
var maxStateFileBytes = 64 << 20

// Save writes the API key records (SHA-256 digests, never secrets) and usage counters to
// GATEWAY_STATE_FILE. It runs on every maintenance tick and at shutdown, and does nothing
// when nothing changed.
//
// Security and reliability:
//   - The data goes to a new temporary file in the same directory, created owner-only (0600)
//     by os.CreateTemp, which is flushed to disk and then renamed over the old file. A crash
//     leaves either the old or the new file, never a half-written one (CWE-367, CWE-732).
//   - A failed save is logged (once per streak) and retried on the next tick. It used to be
//     silent and dropped, so keys created through the admin API were lost at the next
//     restart without any warning (CWE-252, CWE-390).
func (k *KeyStore) Save() {
	if k.stateFile == "" {
		return
	}
	k.saveMu.Lock()
	defer k.saveMu.Unlock()
	k.mu.Lock()
	if !k.dirty {
		k.mu.Unlock()
		return
	}
	k.dirty = false
	d := persisted{Usage: k.usage}
	for id, key := range k.keys {
		if id != "admin-root" { // SECURITY: the root key comes from GATEWAY_ADMIN_KEY and is never stored
			d.Keys = append(d.Keys, key)
		}
	}
	b, err := json.Marshal(d)
	k.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(k.stateFile, b)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		k.dirty = true // retry on the next tick
		if !k.saveFailing {
			// The error names the path, which is configuration, not a secret.
			log.Printf("gateway: saving GATEWAY_STATE_FILE failed (%v); keys and usage changed since the last save are kept in memory and retried", err)
		}
		k.saveFailing = true
		return
	}
	if k.saveFailing {
		log.Printf("gateway: saving GATEWAY_STATE_FILE recovered")
	}
	k.saveFailing = false
}

// writeFileAtomic replaces path with data: owner-only temporary file in the same directory,
// fsync, rename. The temporary file is removed on any error.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp") // SECURITY: created 0600, unique name (no clobbering, CWE-377)
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync() // the new content is on disk before the rename makes it current
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// load reads GATEWAY_STATE_FILE once at start-up. A missing file is a fresh start. Any
// other problem (unreadable, too large, not valid JSON) is returned so the gateway refuses
// to start: running on would drop every stored key and the next save would overwrite the
// file the operator still needs (fail closed, CWE-636).
func (k *KeyStore) load() error {
	if k.stateFile == "" {
		return nil
	}
	f, err := os.Open(k.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(maxStateFileBytes)+1))
	if err != nil {
		return err
	}
	if len(b) > maxStateFileBytes {
		return fmt.Errorf("%s is larger than %d bytes", k.stateFile, maxStateFileBytes)
	}
	var d persisted
	if err := json.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("%s is not valid JSON: %v", k.stateFile, err)
	}
	for _, key := range d.Keys {
		// SECURITY: skip malformed records, and never let a stored record replace the root
		// key derived from GATEWAY_ADMIN_KEY (Save never writes it).
		if key == nil || key.ID == "" || key.ID == "admin-root" || len(key.Hash) != 64 {
			continue
		}
		if validModelScope(key.Models) != nil {
			// SECURITY: a malformed allow-list must not turn into "every model" (fail
			// closed, CWE-636): the record is refused, so the key does not authenticate.
			log.Printf("gateway: skipping key %s in GATEWAY_STATE_FILE: invalid model allow-list", key.ID)
			continue
		}
		if _, ok := ParseTrust(key.MinTrust); key.MinTrust != "" && !ok {
			// SECURITY: TrustOf maps the unknown value to GATEWAY_DEFAULT_MIN_TRUST (never public,
			// CWE-1188). The value itself is not logged (it is file content, CWE-117).
			log.Printf("gateway: key %s in GATEWAY_STATE_FILE has an unknown min_trust; it uses GATEWAY_DEFAULT_MIN_TRUST", key.ID)
		}
		k.keys[key.ID], k.byHash[key.Hash] = key, key.ID
	}
	if d.Usage != nil {
		k.usage = d.Usage
	}
	return nil
}

// ---- compression

var (
	wsRe = regexp.MustCompile(`[ \t]+`)
	nlRe = regexp.MustCompile(`\n{3,}`)
)

func compressText(s string) string {
	return strings.TrimSpace(nlRe.ReplaceAllString(wsRe.ReplaceAllString(s, " "), "\n\n"))
}

func contentOf(m Map) string { s, _ := m["content"].(string); return s }

// CompressMessages collapses whitespace, drops duplicates and trims oldest non-system turns to the budget.
func CompressMessages(msgs []Map, budget int) []Map {
	out := []Map{}
	for _, orig := range msgs {
		m := Map{}
		for k, v := range orig {
			m[k] = v
		}
		if s, ok := m["content"].(string); ok {
			m["content"] = compressText(s)
		}
		if n := len(out); n > 0 && out[n-1]["role"] == m["role"] && contentOf(out[n-1]) == contentOf(m) && m["tool_calls"] == nil {
			continue
		}
		out = append(out, m)
	}
	total := 0
	for _, m := range out {
		total += EstimateTokens(contentOf(m))
	}
	drop := map[int]bool{}
	for i := 0; total > budget && i < len(out)-1; i++ {
		if out[i]["role"] != "system" {
			total -= EstimateTokens(contentOf(out[i]))
			drop[i] = true
		}
	}
	res := []Map{}
	for i, m := range out {
		if !drop[i] {
			res = append(res, m)
		}
	}
	return res
}

// GzipBody gzips only when worthwhile.
func GzipBody(data []byte, min int) ([]byte, bool) {
	if len(data) < min {
		return data, false
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, 5)
	zw.Write(data)
	zw.Close()
	if buf.Len() < len(data) {
		return buf.Bytes(), true
	}
	return data, false
}

// ---- validation

var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func ValidateTools(tools any) string {
	if tools == nil {
		return ""
	}
	l, ok := tools.([]any)
	if !ok || len(l) > 128 {
		return "tools must be a list of at most 128 entries"
	}
	for _, t := range l {
		tm, ok := t.(Map)
		if !ok {
			return "invalid tool definition"
		}
		if ty, has := tm["type"]; has && ty != "function" {
			return "invalid tool definition"
		}
		fn, ok := tm["function"].(Map)
		nm, _ := fn["name"].(string)
		if !ok || !toolName.MatchString(nm) {
			return "invalid tool definition"
		}
		if b, _ := json.Marshal(t); len(b) > 32768 {
			return "tool definition too large"
		}
	}
	return ""
}

func ValidateMessages(msgs any) string {
	l, ok := msgs.([]any)
	if !ok || len(l) == 0 || len(l) > 4096 {
		return "messages must be a non-empty list"
	}
	for _, x := range l {
		m, ok := x.(Map)
		if !ok {
			return "invalid message role"
		}
		switch m["role"] {
		case "system", "user", "assistant", "tool":
		default:
			return "invalid message role"
		}
		if c, has := m["content"]; has && c != nil {
			if _, ok := c.(string); !ok {
				return "message content must be a string"
			}
		}
	}
	return ""
}

// FilterToolCalls drops model-emitted calls to functions the client did not declare.
func FilterToolCalls(calls any, tools []Map) []Map {
	allowed := map[string]bool{}
	for _, t := range tools {
		if fn, ok := t["function"].(Map); ok {
			if n, ok := fn["name"].(string); ok {
				allowed[n] = true
			}
		}
	}
	out := []Map{}
	l, _ := calls.([]any)
	for _, c := range l {
		cm, ok := c.(Map)
		if !ok {
			continue
		}
		fn, _ := cm["function"].(Map)
		if n, _ := fn["name"].(string); allowed[n] {
			out = append(out, cm)
		}
	}
	return out
}

var paramRe = regexp.MustCompile(`(\d+(?:\.\d+)?)b`)

func ModelVRAMGB(model string, over map[string]float64) float64 {
	if v, ok := over[model]; ok {
		return v
	}
	if strings.HasSuffix(model, "-cloud") || strings.Contains(model, ":cloud") {
		return 0
	}
	if m := paramRe.FindStringSubmatch(strings.ToLower(model)); m != nil {
		f, _ := strconv.ParseFloat(m[1], 64)
		return math.Round((f*0.6+1)*10) / 10
	}
	return 4
}

// CheckEndpoint is the SSRF guard for node endpoints (CWE-918).
func CheckEndpoint(raw string, allowPrivate bool) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "invalid endpoint"
	}
	host := u.Hostname()
	if (u.Scheme != "http" && u.Scheme != "https") || host == "" || u.User != nil {
		return "endpoint must be http(s) without credentials"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if host == "metadata.google.internal" {
			return "endpoint not allowed"
		}
		return ""
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return "endpoint address not allowed"
	}
	if !allowPrivate && (ip.IsPrivate() || ip.IsLoopback()) {
		return "private endpoints disabled"
	}
	return ""
}

// SignRequest returns the X-P2P-* headers; the MAC covers sha256 of the uncompressed body.
func SignRequest(key, body []byte, ts int64, nonce string) map[string]string {
	if ts == 0 {
		ts = time.Now().Unix()
	}
	if nonce == "" {
		nonce = randHex(16)
	}
	t := strconv.FormatInt(ts, 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(t + "." + nonce + "." + sha256Hex(body)))
	return map[string]string{"X-P2P-Gateway": "p2p-gateway", "X-P2P-Timestamp": t, "X-P2P-Nonce": nonce, "X-P2P-Signature": hex.EncodeToString(mac.Sum(nil))}
}

// ---- registry

// Node is one inference backend. In shared mode (GATEWAY_REDIS_URL) the identity fields
// come from Redis and LastSeen is rebuilt from the Redis clock on every sync; Inflight
// and Failures stay per replica (they are this replica's load and health observations).
type Node struct {
	ID, Name, Kind, Endpoint, TokenHash, Cluster string
	VRAMGB, RAMGB                                float64
	CPUCores                                     int
	Models                                       []string
	AcceptsGzip, IsStatic                        bool
	// StageEngines lists the split-session stage engines a "distributed" head node runs ("cpp", "nexus"; ADR-038 E5,
	// sharded_pipelines.go). A node CLAIM from registration, allow-listed; empty = a C++ head. It only narrows or
	// orders a pipeline's configured heads.
	StageEngines []string
	// ServesPublic is the node's own opt-in to public-network work (capabilities field
	// serve_public_network, strict boolean, default false). It only ever restricts: a node cannot
	// widen its level by claiming it (ADR-021, design 4.1).
	ServesPublic bool
	// ServesMaster is the node's own opt-in to work from the P2P-AI master gateway (capabilities field serve_master,
	// strict boolean; a node that does not report it does not get master work). ADR-032 M5.
	ServesMaster bool
	// Embeds marks an attached node whose capabilities list the feature "embed_v1": it answers the
	// signed `embed` command (node_embed.go). Strict list of strings; anything else means false (CWE-20).
	Embeds bool
	// ModelInfo marks an attached node whose capabilities list "model_info_v1": it answers the
	// signed model_info command, so /api/show can give its model metadata (node_model_info.go).
	ModelInfo bool
	// LicencePools marks an attached node whose capabilities list "licence_pool_v1" (LIC-10): its NEXUS backend
	// loads a composite model without the optional units the gateway names in `licence_pool.exclude`. Strict list
	// of strings, anything else means false (CWE-20). Used only when GATEWAY_LICENCE_POOLS is on.
	LicencePools bool
	// ModelEngine is what an attached node says its inference goes to (capabilities model_engine, ADR-038 E1):
	// "ollama" or "nexus-proxy"; empty for HTTP nodes and nodes that do not report it. NexusVersion is the NEXUS
	// Engine version from the node's validated `nexus` record, or empty. Both are shown to operators only; routing
	// does not use them yet. Set once when the entry is built.
	ModelEngine, NexusVersion string
	// NexusParity lists the node's models that passed the NEXUS Engine parity gate with its engine version, as
	// confirmed by the gateway's own pass list (GATEWAY_NEXUS_PARITY_LIST_FILE, nexus_parity.go, ADR-038 E3); the
	// node's claim alone never counts. Shown to operators only; routing does not use it yet (E5).
	NexusParity []string
	// Lanes are the engine lanes the node offers (engine_lanes.go, brainstorm/04 NX-1): Ollama, NEXUS proxy, NEXUS
	// native, NEXUS slice swarm. Node claims, bounded and allow-listed; they only order or narrow eligible nodes
	// (engine_routing.go) and pick the automatic-cluster pool. Set once when the entry is built; empty = legacy
	// derivation from ModelEngine.
	Lanes []EngineLane
	// Role is the node's ADR-037 role ("models", "tools" or "both"; tool_host.go nodeRole). Used for the
	// automatic-cluster pool of tool-only nodes. Set once when the entry is built; empty for HTTP nodes.
	Role string
	// Shard is the automatic cluster the node is in (autocluster.go, e.g. "mid-nexus-public-2"), or empty when
	// GATEWAY_AUTO_CLUSTERS is off or the node is not placed. Written only under Registry.mu by the shard book.
	Shard string
	// NexusFeatures are the profile features of a nexus-proxy node's validated `nexus` record (node_model_engine.go,
	// ADR-054 C3). Requests with tools skip a nexus-proxy node without "tool-calls-out" (toolSafeNode).
	NexusFeatures []string
	// MediaKinds and MediaKey are an attached node's media offer (capabilities `media`, ADR-062 MJ1, media_caps.go):
	// the kinds its local NEXUS runtime makes and the Ed25519 key that signs their provenance marks. Both come from
	// the node's authenticated capabilities report; the key decides which marks media_mark.go accepts (CWE-347).
	MediaKinds []string
	MediaKey   []byte
	// Attached marks a node connected to this replica's node attachment listener
	// (node_attach.go). Such nodes are replica-local (never written to Redis) and are called
	// in-process through attachPeer instead of over HTTP at Endpoint.
	Attached   bool
	attachPeer string
	// relayHome is set on an attached node whose session lives on another gateway replica (shared_relay.go):
	// that replica's relay id. Such an entry is reached through Redis (replicaRelay.dispatch), takes plain chat
	// only (no embeddings, model info, provisioning or unload commands), and is never written to the shared
	// registry. Empty for a node attached to this replica.
	relayHome string
	// fedMember is set on a federation hub's entry for a member gateway (federation_hub.go):
	// the member id. Such entries are called in-process through the hub (never over HTTP), do
	// their own memory placement, take plain chat only, and are replica-local (the hub runs
	// as one replica).
	fedMember string
	// Platform is the node's validated capability record v1 (platform_caps.go), or nil. It is
	// a routing hint only (docs/platform-roadmap.md section 3). Set once when the entry is
	// built and never mutated afterwards, so readers need no lock.
	Platform           *PlatformCaps
	LastSeen           float64
	Inflight, Failures int
	// seenAt is the newest heartbeat time this replica knows, on the Redis clock (unix
	// seconds). Shared mode only: when a sync shows it moved forward, some replica took a
	// heartbeat, which resets Failures exactly as a local heartbeat does.
	seenAt float64
	// Devices are the per-GPU memory sizes in GB (attached nodes report each GPU; empty means
	// one device of VRAMGB). MaxLoaded is the node's own cap on loaded models (0 = none
	// reported). Both feed the per-device accounting in scheduler.go.
	Devices   []float64
	MaxLoaded int
	// JobLimit and RatePerMin are the node's own job limits (capabilities "limits": max_concurrent_jobs and
	// rate_limit_per_min, NODE-SPEC section 7; 0 = not reported). The scheduler sends no more work than they allow,
	// so a node is not handed jobs it would refuse with resource_exhausted (added 2026-11-15).
	// SECURITY: a claim that only limits the node's own share of work; bounded on input (CWE-20), and a node that
	// claims more than it takes still refuses the excess, which fails over without a fault (Outcome.Busy).
	JobLimit   int
	RatePerMin float64
	// upKnown, upStandby, upQueued and upSlotLimit are the node's latest ADR-039 upstream report for this gateway
	// (upstream_load.go): standby, its queue for this gateway, and the in-flight count up to which it has free slots.
	// Guarded by Registry.mu. SECURITY: node claims that only narrow routing (NIST AC-6).
	upKnown     bool
	upStandby   bool
	upQueued    int
	upSlotLimit int
	// orchHold and orchOverflow are a Dev-Orchestrator slot node's routing state (orchestrator_slots.go, ADR-039
	// M3b-M3d): orchHold says why it gets no model work yet (its class is being measured; "" = none), and orchOverflow
	// that it waits on the standby list, so it is ranked after every slot holder. Set by the gateway, never by the
	// node; guarded by Registry.mu once registered. SECURITY: they only narrow routing (NIST AC-6).
	orchHold     string
	orchOverflow bool
	// openEnrolled is set when the node joined without the enrollment token (open enrollment, e.g. a Dev-Orchestrator
	// slot node). Set once before Register, read-only after. ADR-039 M9 routes combos by it (tier "slot").
	openEnrolled bool
	// InjectRelay: an attached nexus-proxy node said inject_relay_v1 (ADR-039 M9, routing_inject.go). Set once
	// before Register. SECURITY: a claim that only makes the node eligible for relayed streams; every inject is a
	// signed command the node checks.
	InjectRelay bool
	// Digests maps modelKey(name) to the sha256 digest the node reports for an installed model
	// (the local Ollama's /api/tags). Attached nodes report digests per loaded model instead
	// (scheduler residents). Used for catalog digest pinning (models_catalog.go).
	Digests map[string]string
	// sched is the scheduler's per-node state (residents, quarantine, speed); guarded by Registry.mu.
	sched nodeSched
	// trust is the node's level (trust.go), read with Trust() and written with SetTrust()
	// only by the gateway: registration, approvals, the Redis sync and the admin endpoint.
	// The zero value is public. SECURITY: never set from anything the node sends (CWE-807).
	trust atomic.Uint32
	// Fit is the node's NR-15 fit card (fit_routing.go): a bounded claim, set once when the entry is built.
	Fit *fitCard
	// FitHost groups nodes on one machine for the NR-15 host bandwidth budget (fit_host.go); "" = not grouped.
	FitHost string
	// PowerEco and Draftless are the P11-7 / P11-5 owner-declared decode hints (phase_routing.go): allow-listed
	// claims, set once when the entry is built, used only to reorder inside a tier.
	PowerEco  bool
	Draftless []string
	// fitSeen is the gateway's own per-model decode measurement (fit_routing.go); guarded by Registry.mu.
	fitSeen map[string]*fitObs
}

// Registry holds the nodes this replica can route to. Single replica: it is the whole
// registry. Shared mode: it is a routing cache of Redis (see shared_registry.go); writes
// go to Redis first and Sync refreshes the cache.
type Registry struct {
	mu sync.Mutex
	// demand is the decayed count of placed requests per engine (NR-7, engine_ledger.go). Guarded by mu.
	demand   engineDemand
	Nodes    map[string]*Node
	Clusters []Cluster
	timeout  float64
	clock    Clock
	// shared is set by AttachShared; nil means single-replica mode.
	shared *SharedState
	// attachedVRAM (GATEWAY_RELAY_SHARED_VRAM, PRC-B-16) makes attached nodes, local and relayed, take the shared GPU
	// memory reservations too, keyed by peer id so every replica counts the same device. Guarded by mu.
	attachedVRAM bool
	// allowPrivate is the SSRF policy (GATEWAY_ALLOW_PRIVATE_NODES) re-applied to every
	// endpoint read back from Redis.
	allowPrivate bool
	// maxShared caps the shared registry (maxSharedNodes; lowered only by tests).
	maxShared int
	// gen counts local membership changes. Sync drops a snapshot taken before a change
	// so it cannot undo a registration or removal that happened while it was in flight.
	gen uint64
	// sched holds the scheduling knobs; admin holds operator state overrides by node name
	// (draining, quarantined); onUnload is called (without the lock) for every model the
	// scheduler releases, so the gateway can tell an attached node to unload it. See scheduler.go.
	sched SchedulerConfig
	admin map[string]string
	// rep holds the reputation records of public nodes by node name, repCfg its knobs, repQuarantines how many
	// nodes it quarantined (reputation.go, rank 9a). Guarded by mu.
	rep    map[string]*repEntry
	repCfg ReputationConfig
	// rt holds the opt-in runtime routing switches and prefix the prefix-affinity index (runtime_routing.go);
	// prefix is nil unless GATEWAY_PREFIX_AFFINITY=on.
	rt             RuntimeRouting
	prefix         *prefixIndex
	repQuarantines int
	// onStrike, when set, is called with a node's name on every strike and reputation quarantine (credits.go
	// voids its pending credits). Called with mu held: it must not take mu.
	onStrike func(name string)
	onUnload func(n *Node, m resident)
	// nodeTrust (GATEWAY_NODE_TRUST) is the level of a shared (Redis) node record written by
	// a gateway version without trust levels. Records with a level keep theirs.
	nodeTrust Trust
	// adminCleared is, in shared mode, the Redis time (ms) of the newest "ready" mark this
	// replica applied per node name; nil until the first refresh (shared_sched.go). adminGen
	// counts local operator changes, so a refresh read before one cannot undo it.
	adminCleared map[string]int64
	adminGen     uint64
	// catalog is the operator's model allow-list (GATEWAY_MODEL_CATALOG_FILE); nil = off.
	catalog *ModelCatalog
	// quarantines and unloads count scheduler events for /metrics (guarded by mu).
	quarantines, unloads uint64
	// busyRefusals counts jobs a node refused for capacity (Outcome.Busy), for /metrics (guarded by mu).
	busyRefusals uint64
	// sharedNoRoom counts requests a shared node could not take because the device is full
	// across replicas; sharedUnavailable counts placements made on this replica's ledger alone
	// because Redis could not answer; sharedWarnAt rate-limits the log line about the latter.
	sharedNoRoom, sharedUnavailable uint64
	sharedWarnAt                    float64
	// shards is the automatic-cluster book (autocluster.go); nil = GATEWAY_AUTO_CLUSTERS off. Guarded by mu.
	shards *shardBook
	// ADR-051 R-2 (route_snapshot.go, GATEWAY_ROUTE_SNAPSHOT=on): the published routing snapshot, the lock that keeps
	// to one rebuilder, and frozen = this Registry IS a snapshot copy (read-only: no lazy writes while ranking).
	snap   atomic.Pointer[routeSnapshot]
	snapMu sync.Mutex
	frozen bool
}

func NewRegistry(cl []Cluster, timeout float64, clock Clock) *Registry {
	return &Registry{Nodes: map[string]*Node{}, Clusters: cl, timeout: timeout, clock: clock, maxShared: maxSharedNodes,
		sched: SchedulerConfig{QuarantineSec: 30}, admin: map[string]string{}, nodeTrust: TrustTrusted}
}

// AttachShared switches the registry to Redis-backed, replica-shared mode and loads the
// current shared nodes. Static nodes (the replica's own local Ollama) stay local only.
func (r *Registry) AttachShared(s *SharedState, allowPrivate bool) error {
	r.mu.Lock()
	r.shared, r.allowPrivate = s, allowPrivate
	r.mu.Unlock()
	return r.Sync()
}

// Sync refreshes the routing cache from Redis. A no-op in single-replica mode. On error
// the cache is left as it was, so routing continues on the last good view.
func (r *Registry) Sync() error {
	r.mu.Lock()
	s, gen, agen := r.shared, r.gen, r.adminGen
	r.mu.Unlock()
	if s == nil {
		return nil
	}
	// SECURITY: network I/O happens without the lock, so a slow Redis cannot block routing.
	nodes, now, skipped, err := s.SnapshotNodes(r.allowPrivate)
	if err != nil {
		return err
	}
	if skipped > 0 {
		// SECURITY: invalid records (bad endpoint, corrupt JSON) never reach routing (CWE-20, CWE-918).
		log.Printf("gateway: skipped %d invalid node record(s) in shared state", skipped)
	}
	// Operator states (drain, quarantine, clear) set through any replica (shared_sched.go).
	// On error the nodes are still refreshed, this replica keeps its last view of the states,
	// and the sync loop logs the failure (fail safe, CWE-636).
	marks, skippedMarks, aerr := s.AdminStates()
	if skippedMarks > 0 {
		log.Printf("gateway: skipped %d invalid operator state(s) in shared state", skippedMarks)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gen != gen {
		return nil // a local registration or removal raced this snapshot; the next tick retries
	}
	live := make(map[string]bool, len(nodes))
	for _, sn := range nodes {
		live[sn.rec.ID] = true
		r.mergeShared(sn, now)
	}
	for id, n := range r.Nodes {
		if !n.IsStatic && !n.Attached && !live[id] {
			delete(r.Nodes, id) // removed, re-registered or pruned through another replica
		}
	}
	if aerr != nil {
		return aerr
	}
	if r.adminGen == agen { // else an operator change raced this read; the next tick applies it
		r.applyAdminLocked(marks)
	}
	return nil
}

// mergeShared adds or refreshes one node from Redis. Caller holds r.mu. Local load and
// health observations (Inflight, Failures) survive the refresh.
func (r *Registry) mergeShared(sn *sharedNode, now float64) *Node {
	age := r.timeout*10 + 1 // no heartbeat on record: treat as long offline
	if sn.seen > 0 {
		age = math.Max(0, now-sn.seen)
	}
	lastSeen := r.clock() - age
	n := r.Nodes[sn.rec.ID]
	if n == nil {
		rec := sn.rec
		n = &Node{ID: rec.ID, Name: rec.Name, Kind: rec.Kind, Endpoint: rec.Endpoint, TokenHash: rec.TokenHash,
			VRAMGB: rec.VRAMGB, RAMGB: rec.RAMGB, CPUCores: rec.CPUCores, AcceptsGzip: rec.AcceptsGzip,
			StageEngines: rec.StageEngines, Cluster: r.assign(rec.Kind, rec.VRAMGB), LastSeen: lastSeen, seenAt: sn.seen}
		r.Nodes[n.ID] = n
	}
	if sn.seen > n.seenAt {
		n.seenAt, n.Failures = sn.seen, 0
	}
	if lastSeen > n.LastSeen {
		n.LastSeen = lastSeen
	}
	n.Models = sn.models
	// The level is refreshed on every sync, so an admin change made through another replica
	// (P:nodetrust) reaches this replica's routing within nodeSyncInterval. decodeSharedNode
	// has already refused unknown values; an empty one is a record from before trust levels.
	t, ok := ParseTrust(sn.trust)
	if !ok {
		t = r.nodeTrust
	}
	n.SetTrust(t)
	return n
}

func (r *Registry) TierIndex() map[string]int {
	m := map[string]int{}
	for i, c := range r.Clusters {
		m[c.Name] = i
	}
	return m
}

func (r *Registry) assign(kind string, vram float64) string {
	if kind == "distributed" {
		return "distributed"
	}
	if kind == "cpu" {
		return r.Clusters[0].Name
	}
	best := r.Clusters[0].Name
	for _, c := range r.Clusters {
		if vram >= c.MinGB {
			best = c.Name
		}
	}
	return best
}

// Register adds or replaces a node by name and returns its secret token (only its
// SHA-256 digest is kept, CWE-256). A registered node never replaces a static node of
// the same name. In shared mode the node is written to Redis first, and if Redis refuses
// (ErrRegistryFull) or cannot be reached, nothing is added and the error is returned:
// a token that only one replica accepts would break heartbeats behind a load balancer.
func (r *Registry) Register(n *Node) (string, error) {
	token := randHex(32)
	r.mu.Lock()
	n.ID, n.TokenHash, n.LastSeen = randHex(8), sha256Hex([]byte(token)), r.clock()
	n.Cluster = r.assign(n.Kind, n.VRAMGB)
	s, capacity := r.shared, r.maxShared
	r.mu.Unlock()
	if s != nil && !n.IsStatic && !n.Attached {
		seen, err := s.RegisterNode(n, capacity)
		if err != nil {
			return "", err
		}
		n.seenAt = seen
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropNamedLocked(n.Name)
	r.Nodes[n.ID] = n
	r.gen++
	r.reconcileShardsLocked(r.clock()) // automatic clusters (autocluster.go); no-op when off
	return token, nil
}

// dropNamedLocked removes registered (non-static) nodes called name. Caller holds r.mu.
func (r *Registry) dropNamedLocked(name string) {
	for id, o := range r.Nodes {
		if o.Name == name && !o.IsStatic {
			delete(r.Nodes, id)
		}
	}
}

// ByToken returns the node that owns token, or nil when no node does. err is set only
// when shared state could not be asked; callers answer 503 then, not 401, so nodes do
// not all re-register at once during a Redis outage.
// SECURITY: lookups go by token digest (no timing oracle on the token, CWE-208). In
// shared mode Redis is authoritative, so a node removed or re-registered through another
// replica stops authenticating here at once.
func (r *Registry) ByToken(token string) (*Node, error) {
	if token == "" {
		return nil, nil
	}
	h := sha256Hex([]byte(token))
	r.mu.Lock()
	s := r.shared
	if s == nil {
		defer r.mu.Unlock()
		for _, n := range r.Nodes {
			if SafeEqual(n.TokenHash, h) {
				return n, nil
			}
		}
		return nil, nil
	}
	r.mu.Unlock()
	id, err := s.NodeIDByTokenHash(h)
	if err != nil || id == "" {
		return nil, err
	}
	r.mu.Lock()
	n := r.Nodes[id]
	r.mu.Unlock()
	if n != nil && !n.IsStatic && SafeEqual(n.TokenHash, h) {
		return n, nil
	}
	// Registered through another replica since this replica's last sync: load just it.
	sn, now, err := s.FetchNode(id, r.allowPrivate)
	if err != nil || sn == nil {
		return nil, err
	}
	// SECURITY: the token index and the record must agree (CWE-345).
	if !SafeEqual(sn.rec.TokenHash, h) {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur := r.Nodes[id]; cur != nil && !cur.IsStatic {
		return cur, nil
	}
	r.dropNamedLocked(sn.rec.Name)
	r.gen++
	return r.mergeShared(sn, now), nil
}

// Remove deletes a node. In shared mode it is removed from Redis first (fail closed:
// on a Redis error nothing changes and the error is returned).
func (r *Registry) Remove(id string) error {
	r.mu.Lock()
	s, n := r.shared, r.Nodes[id]
	r.mu.Unlock()
	if s != nil && (n == nil || (!n.IsStatic && !n.Attached)) {
		if _, err := s.RemoveNode(id); err != nil {
			return err
		}
	}
	r.mu.Lock()
	delete(r.Nodes, id)
	r.gen++
	r.reconcileShardsLocked(r.clock()) // automatic clusters (autocluster.go); no-op when off
	r.mu.Unlock()
	return nil
}

// Heartbeat marks n alive and optionally replaces its model list. In shared mode the
// heartbeat is recorded in Redis first; ErrNodeGone means the node was removed or
// re-registered through another replica (the handler answers 401 so it registers again).
func (r *Registry) Heartbeat(n *Node, models []string) error {
	r.mu.Lock()
	s := r.shared
	r.mu.Unlock()
	seen := 0.0
	if s != nil && !n.IsStatic && !n.Attached {
		var alive bool
		var err error
		if seen, alive, err = s.HeartbeatNode(n.ID, models); err != nil {
			return err
		}
		if !alive {
			r.mu.Lock()
			if r.Nodes[n.ID] == n {
				delete(r.Nodes, n.ID)
				r.gen++
			}
			r.mu.Unlock()
			return ErrNodeGone
		}
	}
	r.mu.Lock()
	if seen > n.seenAt {
		n.seenAt = seen
	}
	n.LastSeen, n.Failures = r.clock(), 0
	if models != nil {
		n.Models = models
	}
	r.mu.Unlock()
	return nil
}

func (r *Registry) online(n *Node) bool { return n.IsStatic || r.clock()-n.LastSeen <= r.timeout }

func (r *Registry) Online(n *Node) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.online(n) }

// Rebalance re-evaluates cluster membership and prunes long-dead nodes (no heartbeat for
// ten heartbeat timeouts). In shared mode the prune also runs in Redis, on the Redis
// clock, so a dead node disappears from every replica; any replica may run it (idempotent).
func (r *Registry) Rebalance() []Map {
	r.mu.Lock()
	s := r.shared
	r.mu.Unlock()
	if s != nil {
		if _, err := s.PruneNodes(r.timeout * 10); err != nil {
			log.Printf("gateway: shared node prune failed (%s)", sanitizeRedisErr(err))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	moved := []Map{}
	for id, n := range r.Nodes {
		if c := r.assign(n.Kind, n.VRAMGB); c != n.Cluster {
			moved = append(moved, Map{"node": n.Name, "from": n.Cluster, "to": c})
			n.Cluster = c
		}
		if !n.IsStatic && r.clock()-n.LastSeen > r.timeout*10 {
			delete(r.Nodes, id)
			r.gen++
		}
	}
	// Automatic clusters follow tier moves, trust changes, departures and merge timers (autocluster.go).
	r.reconcileShardsLocked(r.clock())
	return moved
}

func (r *Registry) TiersStatus() []Map {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []Map{}
	for i, c := range r.Clusters {
		total, on, vram := 0, 0, 0.0
		for _, n := range r.Nodes {
			if n.Cluster == c.Name {
				total++
				vram += n.VRAMGB
				if r.online(n) {
					on++
				}
			}
		}
		out = append(out, Map{"name": c.Name, "tier": i, "min_vram_gb": c.MinGB, "apex": i == len(r.Clusters)-1, "nodes_total": total, "nodes_online": on, "total_vram_gb": vram})
	}
	return out
}

func (r *Registry) DistributedStatus() Map {
	r.mu.Lock()
	defer r.mu.Unlock()
	total, on, vram := 0, 0, 0.0
	for _, n := range r.Nodes {
		if n.Cluster == "distributed" {
			total++
			vram += n.VRAMGB
			if r.online(n) {
				on++
			}
		}
	}
	return Map{"name": "distributed", "nodes_total": total, "nodes_online": on, "total_vram_gb": vram}
}
