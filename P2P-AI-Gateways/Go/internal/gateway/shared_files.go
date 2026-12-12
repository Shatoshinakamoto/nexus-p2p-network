// shared_files.go: shared upload storage for several gateway replicas (PRC-A-02 / PRC-B-09, 2026-12-12).
//
// Purpose: with GATEWAY_UPLOAD_SHARED=on, every replica mounts the same upload staging directory and attachment
// directory (a ReadWriteMany volume: NFS, CephFS, EFS, Azure Files, or one host's directory for replicas on that
// host). The bytes are on the shared volume already; what replicas must not do is keep two different views of the
// two JSON indexes (upload sessions, attachments) or overwrite each other's index. This file implements the
// internal/sharedindex Coordinator on Redis: one lock and one version counter per index.
//
// Redis layout (P = GATEWAY_REDIS_PREFIX; the index names are fixed words, never request-derived, CWE-74):
//
//	P:files:<index>:lock  STRING  random 128-bit token of the replica holding the lock, PX sharedIndexLockTTL
//	P:files:<index>:ver   STRING  counter raised after every committed index write
//
// How a write goes (internal/uploads/manager.go, attachments.go): take the lock (SET NX PX, retried with jitter
// for at most sharedIndexLockWait), reload the index if the version moved, change it, write a temp file, check the
// lock is still ours (Lua compare), rename the temp file into place, raise the version (INCR), release the lock
// (Lua compare-and-delete). While a lock is held a goroutine renews it every sharedIndexLockTTL/3, so a slow
// shared filesystem cannot make it expire under a healthy replica; a replica that dies stops renewing and its
// lock frees itself after sharedIndexLockTTL.
//
// Security controls:
//   - CWE-362 / CWE-367: one writer at a time deployment-wide; the lock is checked again right before the rename,
//     so a replica that lost its lock (a long pause) cannot replace an index another replica wrote meanwhile.
//   - CWE-639: a lock token is random (crypto/rand) and compared inside Redis, so one replica cannot release or
//     renew another's lock by accident.
//   - CWE-636: no Redis, no write: the stores report busy (the client retries); reads use the last loaded copy.
//   - CWE-400: every Redis call is bounded by sharedOpTimeout; lock waits by sharedIndexLockWait.
//   - Only lock tokens and counters go to Redis; no file names, owners, digests or contents (CWE-200).
//
// Dependencies: github.com/redis/go-redis/v9 (shared.go) and internal/sharedindex.
package gateway

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sharedindex"
)

const (
	// sharedIndexLockTTL is how long a lock lives without renewal (a dead replica's lock frees after this).
	sharedIndexLockTTL = 15 * time.Second
	// sharedIndexLockWait bounds how long a write waits for the lock before the store answers busy.
	sharedIndexLockWait = 10 * time.Second
)

// sharedIndexCheckLua: KEYS[1] lock; ARGV[1] token. 1 when the lock is still this token's.
var sharedIndexCheckLua = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then return 1 end
return 0
`)

// sharedIndexRenewLua: KEYS[1] lock; ARGV[1] token, ARGV[2] TTL ms. Extends only this token's lock.
var sharedIndexRenewLua = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2]))
  return 1
end
return 0
`)

// sharedIndexReleaseLua: KEYS[1] lock; ARGV[1] token. Deletes only this token's lock.
var sharedIndexReleaseLua = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
`)

// redisIndexCoord is the Redis Coordinator of one shared index.
type redisIndexCoord struct {
	s           *SharedState
	lock, ver   string
	ttl, wait   time.Duration
	renewPeriod time.Duration
}

// newRedisIndexCoord returns the coordinator of the index named name ("uploads" or "attachments").
func newRedisIndexCoord(s *SharedState, name string) *redisIndexCoord {
	base := s.prefix + ":files:" + name
	return &redisIndexCoord{s: s, lock: base + ":lock", ver: base + ":ver", ttl: sharedIndexLockTTL,
		wait: sharedIndexLockWait, renewPeriod: sharedIndexLockTTL / 3}
}

// Version returns the index's version (0 before the first write).
func (c *redisIndexCoord) Version() (int64, error) {
	ctx, cancel := c.s.ctx()
	defer cancel()
	v, err := c.s.c.Get(ctx, c.ver).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, sharedindex.ErrUnavailable
	}
	return v, nil
}

// Lock waits (at most c.wait) for the index lock.
func (c *redisIndexCoord) Lock() (sharedindex.Held, error) {
	token := randHex(16) // SECURITY: crypto/rand token (CWE-330)
	deadline := time.Now().Add(c.wait)
	for {
		ctx, cancel := c.s.ctx()
		ok, err := c.s.c.SetNX(ctx, c.lock, token, c.ttl).Result()
		cancel()
		if err != nil {
			return nil, sharedindex.ErrUnavailable
		}
		if ok {
			h := &redisIndexHeld{c: c, token: token, stop: make(chan struct{})}
			go h.renew()
			return h, nil
		}
		if time.Now().After(deadline) {
			return nil, sharedindex.ErrUnavailable
		}
		// Jittered retry so waiting replicas do not hammer Redis in step (non-security randomness).
		time.Sleep(10*time.Millisecond + time.Duration(rand.IntN(40))*time.Millisecond)
	}
}

// redisIndexHeld is one held lock.
type redisIndexHeld struct {
	c     *redisIndexCoord
	token string
	stop  chan struct{}
	once  sync.Once
}

// renew extends the lock every renewPeriod until Release.
func (h *redisIndexHeld) renew() {
	t := time.NewTicker(h.c.renewPeriod)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
			ctx, cancel := h.c.s.ctx()
			n, err := sharedIndexRenewLua.Run(ctx, h.c.s.c, []string{h.c.lock}, h.token, h.c.ttl.Milliseconds()).Int()
			cancel()
			if err == nil && n == 0 {
				return // lost: Check will refuse the write
			}
		}
	}
}

// Check confirms the lock is still this holder's.
func (h *redisIndexHeld) Check() error {
	ctx, cancel := h.c.s.ctx()
	defer cancel()
	n, err := sharedIndexCheckLua.Run(ctx, h.c.s.c, []string{h.c.lock}, h.token).Int()
	if err != nil {
		return sharedindex.ErrUnavailable
	}
	if n != 1 {
		return sharedindex.ErrLockLost
	}
	return nil
}

// Bump raises the version after the new index is in place.
func (h *redisIndexHeld) Bump() (int64, error) {
	ctx, cancel := h.c.s.ctx()
	defer cancel()
	v, err := h.c.s.c.Incr(ctx, h.c.ver).Result()
	if err != nil {
		return 0, sharedindex.ErrUnavailable
	}
	return v, nil
}

// Release stops the renewal and deletes the lock if it is still this holder's.
func (h *redisIndexHeld) Release() {
	h.once.Do(func() {
		close(h.stop)
		ctx, cancel := context.WithTimeout(context.Background(), sharedOpTimeout)
		defer cancel()
		_, _ = sharedIndexReleaseLua.Run(ctx, h.c.s.c, []string{h.c.lock}, h.token).Result()
	})
}

// useSharedFiles switches the upload manager and the attachment store to shared mode (GATEWAY_UPLOAD_SHARED).
//
// SECURITY: fails the start when either index cannot be locked and loaded (CWE-636).
func (g *Gateway) useSharedFiles(s *SharedState) error {
	if g.AttachmentStore == nil || g.uploads == nil || g.uploads.mgr == nil {
		return errors.New("GATEWAY_UPLOAD_SHARED: the attachment store or upload sessions did not start")
	}
	if err := g.AttachmentStore.UseShared(newRedisIndexCoord(s, "attachments")); err != nil {
		return err
	}
	return g.uploads.mgr.EnableShared(newRedisIndexCoord(s, "uploads"))
}
