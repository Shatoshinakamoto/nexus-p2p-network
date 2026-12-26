// shared.go: optional Redis-backed state shared by every gateway replica.
//
// Purpose: with GATEWAY_REDIS_URL set, rate limits (per IP and per API key), monthly
// usage counters and the API-key registry live in Redis instead of process memory and
// the local state file, so N gateway replicas behind a load balancer enforce ONE set of
// limits and quotas. Without it the gateway behaves exactly as before (single replica).
//
// Trust boundaries: Redis is a trusted backing store reached over the network. Values
// read from it are still decoded defensively (strict JSON, numeric parse checks).
// Request-derived strings (client IP, key IDs) never become Redis key names directly:
// they are SHA-256 hashed first, so they cannot inject key patterns or grow key length.
//
// Security controls:
//   - CWE-770 / NIST SC-5: token buckets evaluated atomically in a Lua script with the
//     Redis server clock, so replicas cannot race or disagree on time.
//   - Fail-safe on outage: rate limits fall back to the replica's local limiter (still
//     limited, just per replica); quota checks and key lookups FAIL CLOSED (request
//     denied) because they cannot be approximated safely (CWE-636, ASVS V1.14).
//   - CWE-256: only SHA-256 key digests are stored, never the key secrets.
//   - CWE-319 / NIST SC-8: rediss:// (TLS 1.2+) is required unless Redis is on loopback
//     or GATEWAY_ALLOW_INSECURE_HTTP is set for development (see config.go).
//   - CWE-532: errors are logged without the connection URL (which can carry a password).
//
// Dependency: github.com/redis/go-redis/v9 (official Redis Go client; pinned in go.mod,
// checked by govulncheck in CI). Tests use github.com/alicebob/miniredis/v2 only.
package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// sharedOpTimeout bounds every Redis round trip so a slow Redis cannot stall requests (CWE-400).
const sharedOpTimeout = 500 * time.Millisecond

// usageTTL keeps a month's counters long enough for reporting, then lets Redis expire them.
const usageTTL = 400 * 24 * time.Hour

// tokenBucketLua is the shared equivalent of TokenBucket.Allow. It uses the Redis server's
// TIME so every replica sees the same clock, and runs atomically (no lost updates).
// KEYS[1] bucket hash; ARGV[1] rate tokens/s; ARGV[2] burst; ARGV[3] TTL seconds.
// Returns {allowed (0|1), retry-after seconds as a string}.
var tokenBucketLua = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local v = redis.call('HMGET', KEYS[1], 'tk', 'ts')
local tokens = tonumber(v[1])
local ts = tonumber(v[2])
if tokens == nil or ts == nil then tokens = burst; ts = now end
local elapsed = now - ts
if elapsed < 0 then elapsed = 0 end
tokens = math.min(burst, tokens + elapsed * rate)
local allowed = 0
local retry = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
elseif rate > 0 then
  retry = (1 - tokens) / rate
else
  retry = 3600
end
redis.call('HSET', KEYS[1], 'tk', tostring(tokens), 'ts', tostring(now))
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
return {allowed, tostring(retry)}
`)

// SharedState is the Redis client plus the key namespace for this gateway deployment.
type SharedState struct {
	c      redis.UniversalClient
	prefix string
}

// NewSharedState connects to rawURL (redis:// or rediss://) in the given mode ("single",
// "sentinel" or "cluster"; "" means single). prefix namespaces every key so several
// deployments can share one Redis safely. The connection is verified with PING.
//
// In cluster mode every key name starts with the hash tag "{prefix}", so all of this
// deployment's keys live in one hash slot. The Lua scripts and MULTI pipelines touch several
// keys at once, and Redis Cluster refuses that across slots (CROSSSLOT); one slot keeps them
// atomic. Cluster mode therefore gives failover, not sharding.
func NewSharedState(rawURL, mode, prefix string) (*SharedState, error) {
	c, err := newRedisClient(rawURL, mode)
	if err != nil {
		return nil, err
	}
	s := &SharedState{c: c, prefix: clusterPrefix(mode, prefix)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.c.Ping(ctx).Err(); err != nil {
		_ = s.c.Close()
		return nil, fmt.Errorf("cannot reach Redis: %v", sanitizeRedisErr(err))
	}
	return s, nil
}

// clusterPrefix is the key prefix for mode: "{prefix}" (a Redis Cluster hash tag) in cluster
// mode, else prefix unchanged, so single-server deployments keep their existing key names.
func clusterPrefix(mode, prefix string) string {
	if mode == redisModeCluster {
		return "{" + prefix + "}"
	}
	return prefix
}

// newRedisClient builds the go-redis client for rawURL in mode, without connecting.
// SECURITY: the URL is never echoed (it may contain a password, CWE-532); TLS is 1.2 or
// later with certificate checks forced on whatever the URL says (CWE-295, NIST SP 800-52r2);
// every round trip has the sharedOpTimeout deadline (CWE-400).
func newRedisClient(rawURL, mode string) (redis.UniversalClient, error) {
	const dial = 2 * time.Second
	switch mode {
	case "", redisModeSingle:
		opt, err := redis.ParseURL(rawURL)
		if err != nil {
			return nil, errors.New("GATEWAY_REDIS_URL is not a valid redis:// or rediss:// URL")
		}
		hardenRedisTLS(opt.TLSConfig, false)
		opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout = dial, sharedOpTimeout, sharedOpTimeout
		return redis.NewClient(opt), nil
	case redisModeSentinel:
		opt, err := redis.ParseFailoverURL(rawURL)
		if err != nil || opt.MasterName == "" {
			return nil, errors.New("GATEWAY_REDIS_URL is not a valid Sentinel URL (redis[s]://host:port?master_name=...&addr=...)")
		}
		hardenRedisTLS(opt.TLSConfig, true)
		opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout = dial, sharedOpTimeout, sharedOpTimeout
		return redis.NewFailoverClient(opt), nil
	case redisModeCluster:
		opt, err := redis.ParseClusterURL(rawURL)
		if err != nil {
			return nil, errors.New("GATEWAY_REDIS_URL is not a valid Redis Cluster URL (redis[s]://host:port?addr=...)")
		}
		hardenRedisTLS(opt.TLSConfig, true)
		opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout = dial, sharedOpTimeout, sharedOpTimeout
		return redis.NewClusterClient(opt), nil
	}
	return nil, errors.New("GATEWAY_REDIS_MODE must be single, sentinel or cluster")
}

// hardenRedisTLS sets the TLS floor on a parsed client config (nil = plaintext, already
// limited to loopback or development by validateRedis).
// SECURITY: InsecureSkipVerify is forced off even if the URL asked for skip_verify (CWE-295).
// With several hosts (Sentinel, Cluster) the parser pins ServerName to the FIRST host, so
// every other server would be checked against the wrong name; clearing it makes each
// connection verify the certificate of the host it actually dials (crypto/tls takes the
// name from the dial address).
func hardenRedisTLS(cfg *tls.Config, manyHosts bool) {
	if cfg == nil {
		return
	}
	cfg.MinVersion = tls.VersionTLS12
	cfg.InsecureSkipVerify = false
	if manyHosts {
		cfg.ServerName = ""
	}
}

// newSharedStateFromClient is used by tests (miniredis) to skip URL parsing.
func newSharedStateFromClient(c redis.UniversalClient, prefix string) *SharedState {
	return &SharedState{c: c, prefix: prefix}
}

// Close releases the connection pool.
func (s *SharedState) Close() error { return s.c.Close() }

func (s *SharedState) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), sharedOpTimeout)
}

// name builds "<prefix>:<kind>:<sha256(id)>". SECURITY: hashing keeps request-derived
// identifiers (IPs, key IDs) from shaping Redis key names (CWE-74) and bounds their length.
func (s *SharedState) name(kind, id string) string {
	h := sha256.Sum256([]byte(id))
	return s.prefix + ":" + kind + ":" + hex.EncodeToString(h[:16])
}

// sanitizeRedisErr strips nothing sensitive today (go-redis errors carry no credentials),
// but centralises the decision so log lines stay reviewable.
func sanitizeRedisErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// AllowRate takes one token from the shared bucket scope/id.
func (s *SharedState) AllowRate(scope, id string, rate, burst float64) (bool, float64, error) {
	if rate <= 0 || burst < 1 {
		return false, 0, errors.New("invalid rate/burst")
	}
	// Bucket refills completely in burst/rate seconds; keep it a little longer, then expire.
	ttl := int64(burst/rate) + 60
	ctx, cancel := s.ctx()
	defer cancel()
	res, err := tokenBucketLua.Run(ctx, s.c, []string{s.name("rl:"+scope, id)},
		strconv.FormatFloat(rate, 'f', -1, 64), strconv.FormatFloat(burst, 'f', -1, 64), ttl).Slice()
	if err != nil || len(res) != 2 {
		if err == nil {
			err = errors.New("unexpected script reply")
		}
		return false, 0, err
	}
	allowed, _ := res[0].(int64)
	retryStr, _ := res[1].(string)
	retry, perr := strconv.ParseFloat(retryStr, 64)
	if perr != nil || retry < 0 {
		return false, 0, errors.New("bad retry value from Redis")
	}
	return allowed == 1, retry, nil
}

func (s *SharedState) usageKey(id, month string) string { return s.name("usage:"+month, id) }

// RecordUsage adds one request's tokens to the shared monthly counters.
func (s *SharedState) RecordUsage(id, month string, p, c int64) error {
	ctx, cancel := s.ctx()
	defer cancel()
	k := s.usageKey(id, month)
	pipe := s.c.TxPipeline()
	pipe.HIncrBy(ctx, k, "p", p)
	pipe.HIncrBy(ctx, k, "c", c)
	pipe.HIncrBy(ctx, k, "r", 1)
	pipe.Expire(ctx, k, usageTTL)
	_, err := pipe.Exec(ctx)
	return err
}

// Usage returns the shared monthly counters (zeros when none recorded yet).
func (s *SharedState) Usage(id, month string) (p, c, r int64, err error) {
	ctx, cancel := s.ctx()
	defer cancel()
	fields := []string{"p", "c", "r"}
	vals, err := s.c.HMGet(ctx, s.usageKey(id, month), fields...).Result()
	if err != nil {
		return 0, 0, 0, err
	}
	out := [3]int64{}
	for i, v := range vals {
		if v == nil {
			continue
		}
		str, ok := v.(string)
		n, perr := strconv.ParseInt(str, 10, 64)
		if !ok || perr != nil {
			return 0, 0, 0, errors.New("corrupt usage counter in Redis")
		}
		if n < 0 {
			// SECURITY: a counter below zero is not a use a cap can be compared with; it starts at 0 again (CWE-636,
			// CWE-1284). An addition of another replica at this very moment may be lost. Since node_counts.go no
			// answer can bring one about.
			if err := s.c.HSet(ctx, s.usageKey(id, month), fields[i], 0).Err(); err != nil {
				return 0, 0, 0, err
			}
			n = 0
		}
		out[i] = n
	}
	return out[0], out[1], out[2], nil
}

func (s *SharedState) keysHash() string   { return s.prefix + ":keys" }
func (s *SharedState) digestHash() string { return s.prefix + ":keydigest" }

// PutKey stores a key record (digest only, never the secret) and its digest index.
// onlyIfAbsent is used when importing a local state file so Redis stays authoritative.
func (s *SharedState) PutKey(k *APIKey, onlyIfAbsent bool) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	ctx, cancel := s.ctx()
	defer cancel()
	if onlyIfAbsent {
		ok, err := s.c.HSetNX(ctx, s.keysHash(), k.ID, b).Result()
		if err != nil || !ok {
			return err
		}
		return s.c.HSet(ctx, s.digestHash(), k.Hash, k.ID).Err()
	}
	pipe := s.c.TxPipeline()
	pipe.HSet(ctx, s.keysHash(), k.ID, b)
	pipe.HSet(ctx, s.digestHash(), k.Hash, k.ID)
	_, err = pipe.Exec(ctx)
	return err
}

// DeleteKey removes a key everywhere; reports whether it existed.
func (s *SharedState) DeleteKey(id string) (bool, error) {
	k, err := s.GetKey(id)
	if err != nil || k == nil {
		return false, err
	}
	ctx, cancel := s.ctx()
	defer cancel()
	pipe := s.c.TxPipeline()
	pipe.HDel(ctx, s.keysHash(), id)
	pipe.HDel(ctx, s.digestHash(), k.Hash)
	_, err = pipe.Exec(ctx)
	return err == nil, err
}

// GetKey loads one key record by ID (nil, nil when absent).
func (s *SharedState) GetKey(id string) (*APIKey, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	b, err := s.c.HGet(ctx, s.keysHash(), id).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeKey(b)
}

// KeyByDigest resolves a SHA-256 key digest to its record (nil, nil when unknown).
func (s *SharedState) KeyByDigest(digest string) (*APIKey, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	id, err := s.c.HGet(ctx, s.digestHash(), digest).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := s.GetKey(id)
	// SECURITY: the record must agree with the index; a mismatch is treated as unknown (CWE-345).
	if err != nil || k == nil || k.Hash != digest {
		return nil, err
	}
	return k, nil
}

// AllKeys lists every shared key record.
func (s *SharedState) AllKeys() ([]*APIKey, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	m, err := s.c.HGetAll(ctx, s.keysHash()).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*APIKey, 0, len(m))
	for _, v := range m {
		k, err := decodeKey([]byte(v))
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// decodeKey parses a stored key strictly and re-validates the fields that drive authorization.
func decodeKey(b []byte) (*APIKey, error) {
	var k APIKey
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, errors.New("corrupt key record in Redis")
	}
	if k.ID == "" || len(k.Hash) != 64 || !validRole(k.Role) || (k.Issuer != "" && (k.Role != "user" || !keyIDOnlyRe.MatchString(k.Issuer))) || k.ID == "admin-root" || validModelScope(k.Models) != nil || !validateStoredKeyLicence(k.Licence) {
		return nil, errors.New("invalid key record in Redis")
	}
	return &k, nil
}

// SharedLimiter applies one rate-limit scope across replicas, falling back to the local
// limiter when Redis is unavailable so limits stay enforced (per replica) during an outage.
type SharedLimiter struct {
	shared       *SharedState
	scope        string
	local        *RateLimiter
	defRate, def float64
}

// NewSharedLimiter wraps local with the shared scope (e.g. "ip" or "key").
func NewSharedLimiter(s *SharedState, scope string, local *RateLimiter, rate, burst float64) *SharedLimiter {
	return &SharedLimiter{shared: s, scope: scope, local: local, defRate: rate, def: burst}
}

// Allow has the same contract as RateLimiter.Allow.
func (l *SharedLimiter) Allow(key string, rate, burst float64) (bool, float64) {
	if rate <= 0 {
		rate, burst = l.defRate, l.def
	}
	ok, retry, err := l.shared.AllowRate(l.scope, key, rate, burst)
	if err != nil {
		// SECURITY: degrade to the local limiter, never to "unlimited" (fail safe, NIST SC-5).
		log.Printf("gateway: shared rate limit unavailable (%s), using local limiter", sanitizeRedisErr(err))
		return l.local.Allow(key, rate, burst)
	}
	return ok, retry
}

// Limiter is satisfied by RateLimiter (single replica) and SharedLimiter (Redis).
type Limiter interface {
	Allow(key string, rate, burst float64) (bool, float64)
}
