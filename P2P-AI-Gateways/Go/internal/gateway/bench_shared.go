package gateway

// bench_shared.go -- NBS-15 follow-up: one benchmark queue shared by every replica of a gateway (GATEWAY_REDIS_URL).
//
// Security (read first): NIST AU-9 / AU-10 and CWE-345 (the shared log is the same signed, hash-chained lines as the
// queue file; every replica re-verifies each line it reads from Redis with the queue public key before applying it,
// so Redis is storage, not a trusted party); CWE-362 / NIST SC-24 (a Redis lock serialises queue changes, and the
// append itself is one Lua script that only adds line N when the list holds exactly N-1 lines, so even a replica
// whose lock expired can never fork the chain); CWE-400 / CWE-770 (pages of at most 1,000 lines, lines and records
// size-capped, heartbeats and records expire); CWE-636 (no lock, an unreadable or unverifiable line, or a failed
// append answers 503: the queue stops rather than diverging); CWE-74 (Redis key names are hashed, SharedState.name).
//
// Purpose: behind a load balancer every replica has its own in-memory book (bench_queue.go). Without sharing, a job
// queued on replica A is invisible to a provider that claims through replica B. With Redis on:
//
//	every bench request   take <prefix>:benchq:lock, read new lines from <prefix>:benchq:log, verify + apply them
//	every queue change    sign line N, Lua "append if LLEN == N-1", then apply (and mirror into the local file)
//	heartbeat             <prefix>:benchq:hb:<job/shard> = new expiry (PX = lease period); sweep reads it first
//	result upload         <prefix>:benchq:rec:<sha256> = the record (7 days), so any replica can verify it
//	capability advert     <prefix>:benchq:adv:<key> = advert + signature until it expires; re-verified when read
//
// Each replica appends the lines it reads to its own GATEWAY_BENCH_QUEUE_FILE (when set), so the file stays a full
// verified copy for restarts and for GET /v1/bench/log. All replicas need the same GATEWAY_BENCH_KEY_FILE (the queue
// signing key), which is checked at start. Contributor credits for verdicts are booked only by the replica that
// appends the verdict (replayed lines never book, bench_credits.go). Compaction (bench_compact.go) is refused in
// shared mode: the Redis list is the shared chain and is not trimmed yet.
//
// Dependencies: github.com/redis/go-redis/v9 (already the gateway's Redis client, shared.go); no new module.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	benchSharedLockTTL  = 10 * time.Second      // longer than any bench request; the append script guards overruns
	benchSharedLockWait = 3 * time.Second       // a request waits at most this long for the lock, then 503
	benchSharedPage     = 1000                  // lines per LRANGE while catching up (CWE-400)
	benchSharedRecTTL   = 7 * 24 * time.Hour    // uploaded records kept in Redis for verification on any replica
	benchSharedHBMax    = 24 * time.Hour        // bound on a heartbeat key's life
	benchSharedAdvMax   = 31 * 24 * time.Hour   // bound on a stored advert's life
	benchSharedMaxLines = int64(50_000_000)     // refuse a list longer than this (CWE-770)
	benchSharedRecMax   = int64(benchMaxResult) // a stored record is at most 1 MiB, like the local copy
	benchSharedAdvBytes = 4096                  // a stored advert + signature fits easily
	benchSharedNameKind = "benchq"              // Redis key family
)

// benchAppendLua appends ARGV[2] to KEYS[1] only when the list holds exactly ARGV[1] lines (the line's N-1).
// SECURITY: the chain can never fork, even when a lock expired mid-request (CWE-362).
var benchAppendLua = redis.NewScript(`
if redis.call('LLEN', KEYS[1]) ~= tonumber(ARGV[1]) then return 0 end
redis.call('RPUSH', KEYS[1], ARGV[2])
return 1`)

// benchUnlockLua deletes the lock only when it still holds this request's token.
var benchUnlockLua = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`)

func (s *SharedState) benchLogKey() string  { return s.prefix + ":" + benchSharedNameKind + ":log" }
func (s *SharedState) benchLockKey() string { return s.prefix + ":" + benchSharedNameKind + ":lock" }
func (s *SharedState) benchHBKey(job string, shard int) string {
	return s.name(benchSharedNameKind+":hb", job+"/"+strconv.Itoa(shard))
}
func (s *SharedState) benchRecKey(digest string) string {
	return s.name(benchSharedNameKind+":rec", digest)
}
func (s *SharedState) benchAdvKey(key string) string { return s.name(benchSharedNameKind+":adv", key) }

// attachBenchShared puts book b in shared mode when this gateway has Redis. It fails closed (loadErr) without a
// queue key file: replicas with different keys could not verify each other's lines.
func (g *Gateway) attachBenchShared(b *benchBook) {
	if b == nil || g.shared == nil || b.loadErr != nil {
		return
	}
	if g.Cfg.Fabric.BenchKeyFile == "" {
		b.loadErr = errors.New("a shared benchmark queue (GATEWAY_REDIS_URL) needs the same GATEWAY_BENCH_KEY_FILE on every replica")
		log.Printf("bench: %v", b.loadErr)
		return
	}
	if b.logBase != 0 {
		b.loadErr = errors.New("a compacted queue file cannot join a shared queue; start the replica from the shared log")
		log.Printf("bench: %v", b.loadErr)
		return
	}
	b.sh = g.shared
	b.mu.Lock()
	err := b.sharedSeed()
	if err == nil {
		err = b.sharedCatchUp()
	}
	b.mu.Unlock()
	if err != nil {
		b.loadErr = err
		log.Printf("bench: shared queue not loaded (%v); benchmark queue routes answer 503", err)
	}
}

// sharedSeed moves a single gateway's existing queue into Redis: when the shared log is empty and the local file has
// lines, they are pushed in order (each with the "LLEN == N-1" script), under the shared lock. Caller holds b.mu.
//
// Security: the pushed lines are the ones openFile already verified; replicas reading them verify them again.
func (b *benchBook) sharedSeed() error {
	if b.n == 0 || b.file == nil {
		return nil
	}
	ctx, cancel := b.sh.ctx()
	total, err := b.sh.c.LLen(ctx, b.sh.benchLogKey()).Result()
	cancel()
	if err != nil || total != 0 {
		return nil // catch-up decides (an error or a longer/shorter list is reported there)
	}
	unlock, err := b.sharedLock()
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(b.file.Name())
	if err != nil || int64(len(raw)) != b.fileSize {
		return errors.New("cannot read the local queue file to seed the shared queue")
	}
	n := int64(0)
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		n++
		if err := b.sharedAppend([]byte(line), n); err != nil {
			return errors.New("seeding the shared queue stopped at line " + strconv.FormatInt(n, 10) + ": " + err.Error())
		}
	}
	log.Printf("bench: seeded the shared queue with %d line(s) from the local queue file", n)
	return nil
}

// sharedLock takes the shared queue lock, waiting up to benchSharedLockWait. It returns the unlock function.
func (b *benchBook) sharedLock() (func(), error) {
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return nil, errors.New("random source failed")
	}
	token := hex.EncodeToString(tok[:])
	key := b.sh.benchLockKey()
	deadline := time.Now().Add(benchSharedLockWait)
	for {
		ctx, cancel := b.sh.ctx()
		got, err := b.sh.c.SetNX(ctx, key, token, benchSharedLockTTL).Result()
		cancel()
		if err != nil {
			return nil, errors.New("shared queue lock unavailable: " + sanitizeRedisErr(err))
		}
		if got {
			return func() {
				ctx, cancel := b.sh.ctx()
				defer cancel()
				_ = benchUnlockLua.Run(ctx, b.sh.c, []string{key}, token).Err()
			}, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("shared queue lock busy")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// sharedCatchUp reads, verifies and applies every line other replicas appended. Caller holds b.mu.
//
// Security: each line goes through replay (chain + Ed25519 signature + field checks), exactly like a line read from
// the local file (CWE-345, CWE-20). A line that fails stops the queue (CWE-636).
func (b *benchBook) sharedCatchUp() error {
	// SECURITY: before a line is applied that could no longer be copied to the local file. The copy may have stopped
	// (mirror) while this request waited for b.mu; one more line would then leave a gap in it (CWE-362, NIST AU-10).
	if b.closed {
		return errBenchClosed
	}
	if b.loadErr != nil {
		return b.loadErr
	}
	for {
		ctx, cancel := b.sh.ctx()
		total, err := b.sh.c.LLen(ctx, b.sh.benchLogKey()).Result()
		if err == nil && total > b.n {
			var lines []string
			lines, err = b.sh.c.LRange(ctx, b.sh.benchLogKey(), b.n, b.n+benchSharedPage-1).Result()
			cancel()
			if err != nil {
				return errors.New("shared queue log unreadable: " + sanitizeRedisErr(err))
			}
			for _, line := range lines {
				if len(line) >= benchLineLimit {
					return errors.New("shared queue log line too long")
				}
				if err := b.replay([]byte(line)); err != nil {
					return errors.New("shared queue log line " + strconv.FormatInt(b.n+1, 10) + ": " + err.Error())
				}
				if err := b.mirror([]byte(line)); err != nil {
					return err
				}
			}
			continue
		}
		cancel()
		if err != nil {
			return errors.New("shared queue log unreadable: " + sanitizeRedisErr(err))
		}
		if total > benchSharedMaxLines {
			return errors.New("shared queue log is longer than the gateway accepts")
		}
		if total < b.n {
			// The shared list lost lines this replica already applied (Redis was flushed or replaced).
			return errors.New("the shared queue log is shorter than this replica's copy; restore Redis or start a fresh queue")
		}
		return nil
	}
}

// sharedAppend appends a signed line to the shared log. Caller holds b.mu and the shared lock.
func (b *benchBook) sharedAppend(line []byte, n int64) error {
	ctx, cancel := b.sh.ctx()
	defer cancel()
	got, err := benchAppendLua.Run(ctx, b.sh.c, []string{b.sh.benchLogKey()}, n-1, string(line)).Int()
	if err != nil {
		return errors.New("shared queue append failed: " + sanitizeRedisErr(err))
	}
	if got != 1 {
		return errors.New("shared queue moved on (another replica appended); try again")
	}
	return nil
}

// mirror appends a line read from or written to the shared log to the local queue file, when there is one.
//
// Security: the line is already part of the shared log and of this replica's memory. If the local copy misses it, no
// later line may follow it there, because the next start would refuse a file with a gap (NIST AU-10). So this replica
// stops with 503; after a restart it reads the missing lines from the shared log again (CWE-636).
func (b *benchBook) mirror(line []byte) error {
	if b.file == nil {
		return nil
	}
	if err := b.writeLine(line); err != nil {
		if b.loadErr == nil {
			b.loadErr = errors.New("local queue file not writable; free some space and restart")
		}
		return b.loadErr
	}
	return nil
}

// sharedHeartbeat records a lease extension for other replicas. Caller holds b.mu.
func (b *benchBook) sharedHeartbeat(job string, shard int, until time.Time) {
	ttl := time.Until(until)
	if ttl <= 0 || ttl > benchSharedHBMax {
		ttl = benchSharedHBMax
	}
	ctx, cancel := b.sh.ctx()
	defer cancel()
	if err := b.sh.c.Set(ctx, b.sh.benchHBKey(job, shard), until.UnixMilli(), ttl).Err(); err != nil {
		log.Printf("bench: shared heartbeat not stored (%s); other replicas may expire the lease early", sanitizeRedisErr(err))
	}
}

// sharedExpiry is the latest heartbeat expiry any replica recorded for a shard, or the zero time.
func (b *benchBook) sharedExpiry(job string, shard int) time.Time {
	ctx, cancel := b.sh.ctx()
	defer cancel()
	ms, err := b.sh.c.Get(ctx, b.sh.benchHBKey(job, shard)).Int64()
	if err != nil || ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// sharedPutRecord keeps an uploaded record in Redis so any replica can verify it (bench_verify.go readRecord).
func (b *benchBook) sharedPutRecord(digest string, raw []byte) {
	if int64(len(raw)) > benchSharedRecMax {
		return
	}
	ctx, cancel := b.sh.ctx()
	defer cancel()
	if err := b.sh.c.Set(ctx, b.sh.benchRecKey(digest), raw, benchSharedRecTTL).Err(); err != nil {
		log.Printf("bench: record %s not shared (%s); only this replica can verify it", digest, sanitizeRedisErr(err))
	}
}

// sharedGetRecord reads a record another replica stored. The caller re-hashes it (CWE-345).
func (b *benchBook) sharedGetRecord(digest string) []byte {
	ctx, cancel := b.sh.ctx()
	defer cancel()
	raw, err := b.sh.c.Get(ctx, b.sh.benchRecKey(digest)).Bytes()
	if err != nil || int64(len(raw)) > benchSharedRecMax {
		return nil
	}
	return raw
}

// benchSharedAdvert is what a stored advert holds: the advert and its hex signature.
type benchSharedAdvert struct {
	Advert    BenchAdvert `json:"advert"`
	Signature string      `json:"signature"`
}

// sharedPutAdvert stores a verified advert until it expires.
func (b *benchBook) sharedPutAdvert(key string, a *BenchAdvert, sig string) {
	raw, err := json.Marshal(benchSharedAdvert{Advert: *a, Signature: sig})
	if err != nil || len(raw) > benchSharedAdvBytes {
		return
	}
	ttl := time.Until(time.Unix(a.ExpiresAt, 0))
	if ttl <= 0 {
		return
	}
	if ttl > benchSharedAdvMax {
		ttl = benchSharedAdvMax
	}
	ctx, cancel := b.sh.ctx()
	defer cancel()
	_ = b.sh.c.Set(ctx, b.sh.benchAdvKey(key), raw, ttl).Err()
}

// sharedAdvert loads the advert another replica stored for key, re-verifying its signature (Redis is not trusted).
func (b *benchBook) sharedAdvert(key string, now time.Time) (*BenchAdvert, string) {
	ctx, cancel := b.sh.ctx()
	defer cancel()
	raw, err := b.sh.c.Get(ctx, b.sh.benchAdvKey(key)).Bytes()
	if err != nil || len(raw) > benchSharedAdvBytes {
		return nil, ""
	}
	var st benchSharedAdvert
	if json.Unmarshal(raw, &st) != nil {
		return nil, ""
	}
	// SECURITY: the same checks as a posted advert: key binding, sizes, Ed25519 signature (CWE-345). Freshness of
	// issued_at was checked by the replica that accepted it, so it is checked here at issue time, and the advert
	// must not have expired now.
	if checkAdvert(&st.Advert, st.Signature, key, time.Unix(st.Advert.IssuedAt, 0)) != "" ||
		!time.Unix(st.Advert.ExpiresAt, 0).After(now) {
		return nil, ""
	}
	return &st.Advert, st.Signature
}

// sharedProv is key's provider entry, filled from the shared advert another replica stored when this replica has no
// live one. Caller holds b.mu. It may return nil (no entry yet).
func (b *benchBook) sharedProv(key string, now time.Time) *benchProv {
	p := b.provs[key]
	if b.sh == nil || (p != nil && p.liveAdvert(now) != nil) {
		return p
	}
	if a, _ := b.sharedAdvert(key, now); a != nil {
		if p == nil {
			p = &benchProv{}
			b.provs[key] = p
		}
		p.advert = a
	}
	return p
}
