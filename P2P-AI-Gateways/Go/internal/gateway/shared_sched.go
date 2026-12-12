// shared_sched.go: scheduler state shared by every gateway replica (Redis): operator node
// states and the memory that running requests hold on shared nodes.
//
// Purpose: with GATEWAY_REDIS_URL set, several gateway replicas route to the same
// HTTP-registered nodes (shared_registry.go). Each replica's scheduler ledger
// (scheduler.go) only sees its own requests, so before this file:
//   - two replicas could each place a different model on the same GPU at the same time and
//     promise it more memory than it has (over-allocation, CWE-770), and
//   - a drain, quarantine or clear sent to one replica (POST /v1/admin/nodes/state) did not
//     reach the others, so they kept sending work to a node the operator had taken out.
//
// How it works:
//   - Memory reservations. A request on a shared node takes a reservation in Redis for the
//     node's device, next to the replica's own ledger entry. The reservation names the model
//     (hashed), the model's memory and the request's extra context memory (KV cache). One
//     atomic Lua script drops expired reservations, adds up what live ones hold (a model's
//     memory counts once per device however many requests use it, context memory adds up)
//     and admits the request only if the total, with this request, fits the device.
//     Reservations expire on the Redis clock after leaseTTL unless renewed (every leaseTTL/3,
//     the same Lease type as the per-key concurrency leases in shared_leases.go), so a
//     replica that crashes gives its memory back without operator action.
//   - Operator states. POST /v1/admin/nodes/state writes the state to Redis first (draining,
//     quarantined, or a "ready" mark that clears them), then applies it locally. Every
//     replica reads the states on each registry refresh (Registry.Sync, every 2 s) and
//     applies them. A "ready" mark also clears the automatic quarantine on the replicas that
//     see it; marks older than adminReadyKeep are pruned.
//
// Redis layout (P = GATEWAY_REDIS_PREFIX):
//
//	P:vram:<d>:<h>  ZSET  reservation -> expiry (Redis clock, ms); h = SHA-256(node ID), d = device
//	                      member "<lease id>|<model hash>|<model milli-GB>|<context milli-GB>"
//	P:nodeadmin     HASH  node name -> "<draining|quarantined|ready>|<Redis clock, ms>"
//
// Trust boundaries: Redis is trusted storage (shared.go), but everything read back is
// parsed strictly. Model names and node IDs never shape key names or members directly:
// they are hashed (CWE-74). Node names in P:nodeadmin passed nameRe at the admin route and
// pass it again when read back.
//
// Security controls:
//   - CWE-770 / CWE-362 / NIST SC-5: check and add are one Lua script on the Redis clock, so
//     replicas cannot race past a device's memory.
//   - CWE-636 / fail safe: if Redis cannot answer, or holds a reservation it cannot parse,
//     the replica's own ledger still limits the node (per replica, never unaccounted), the
//     same rule as the shared rate limits, so routing keeps working on the last good view.
//     An operator state change that Redis cannot store answers 503 and changes nothing.
//   - CWE-770: at most maxVRAMLeases reservations per device and maxAdminStates operator
//     states; past that, requests are refused rather than the sets growing.
//   - CWE-639: reservation IDs are random 128-bit values that never leave the gateway.
//   - NIST SI-17 / AU-2: drains and quarantines reach every replica within one refresh;
//     operator changes are logged by the admin route (server.go).
//
// Attached nodes (node_attach.go) keep their home replica's exact ledger as the only check, unless
// GATEWAY_RELAY_SHARED_VRAM is on (PRC-B-16, 2026-12-12): then the home replica's entry and every
// relayed entry of the node on other replicas reserve here too, under "peer:<peer id>" (hashed like
// every node ID), so the replicas share one view of the node's GPU memory.
//
// Dependency: github.com/redis/go-redis/v9 (see shared.go). Tests use miniredis.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// maxVRAMLeases caps the reservations one device can hold at once (CWE-770). It is far
	// above GATEWAY_NODE_MAX_INFLIGHT for any real node and bounds the work of one acquire.
	maxVRAMLeases = 1024
	// adminReadyKeep is how long a "ready" mark (an operator clear) stays in Redis so every
	// replica sees it; longer than any refresh interval, short enough to keep the hash small.
	adminReadyKeep = time.Hour
)

// ErrSharedVRAMCorrupt means a reservation in Redis could not be parsed, so the device's
// shared total is unknown; the caller treats it like an outage (its own ledger decides).
var ErrSharedVRAMCorrupt = errors.New("invalid memory reservation in shared state")

// vramAcquireLua: KEYS[1] the device's reservation set. ARGV: [1] member, [2] model hash,
// [3] model milli-GB, [4] context milli-GB, [5] device milli-GB, [6] TTL ms, [7] cap.
// Returns 1 when added, 0 when the device has no room (or the cap is reached), -1 when a
// stored member cannot be parsed.
var vramAcquireLua = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
local live = redis.call('ZRANGE', KEYS[1], 0, -1)
if #live >= tonumber(ARGV[7]) then return 0 end
local weights = {}
local ctx = 0
for _, m in ipairs(live) do
  local mh, w, k = string.match(m, '^%x+|(%x+)|(%d+)|(%d+)$')
  if not mh then return -1 end
  w = tonumber(w)
  if (weights[mh] or 0) < w then weights[mh] = w end
  ctx = ctx + tonumber(k)
end
local nw = tonumber(ARGV[3])
if (weights[ARGV[2]] or 0) < nw then weights[ARGV[2]] = nw end
local total = ctx + tonumber(ARGV[4])
for _, w in pairs(weights) do total = total + w end
if total > tonumber(ARGV[5]) then return 0 end
local ttl = tonumber(ARGV[6])
redis.call('ZADD', KEYS[1], now + ttl, ARGV[1])
redis.call('PEXPIRE', KEYS[1], ttl * 2)
return 1
`)

// adminSetLua: KEYS[1] P:nodeadmin. ARGV: [1] node name, [2] state, [3] cap, [4] keep ms
// for ready marks. Prunes old ready marks, then stores "<state>|<now ms>". Returns the
// Redis time in ms, or 0 when the hash is full and the name is new.
var adminSetLua = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local cutoff = now - tonumber(ARGV[4])
local all = redis.call('HGETALL', KEYS[1])
for i = 1, #all, 2 do
  local st, at = string.match(all[i + 1], '^(%a+)|(%d+)$')
  if st == nil or (st == 'ready' and tonumber(at) < cutoff) then redis.call('HDEL', KEYS[1], all[i]) end
end
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 0 and redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[3]) then return 0 end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2] .. '|' .. now)
return now
`)

// adminMark is one operator state read from Redis; at is the Redis clock in ms.
type adminMark struct {
	state string
	at    int64
}

var adminMarkRe = regexp.MustCompile(`^(draining|quarantined|ready)\|([0-9]{1,15})$`)

// vramSet is the reservation set of device d of node id.
func (s *SharedState) vramSet(id string, d int) string {
	return s.name("vram:"+strconv.Itoa(d), id)
}

// milliGB converts GB to whole milli-GB for the script. up rounds up (what a request
// holds: never under-counted), otherwise down (what a device offers). Values are clamped
// to [0, 1e9] so no float reaches Redis as NaN, Inf or an exponent (CWE-20).
func milliGB(gb float64, up bool) int64 {
	if !(gb > 0) {
		return 0
	}
	v := gb * 1000
	if up {
		v = math.Ceil(v)
	} else {
		v = math.Floor(v)
	}
	return int64(math.Min(v, 1e9))
}

// modelHash names a model inside a reservation without putting the tag itself there
// (CWE-74). modelKey makes "m" and "m:latest" one model, as the local ledger does.
func modelHash(model string) string {
	h := sha256.Sum256([]byte(modelKey(model)))
	return hex.EncodeToString(h[:8])
}

// AcquireVRAM reserves memory for one request on device d (deviceGB in size) of the shared
// node id: modelGB for the model (counted once per device however many requests use it)
// plus ctxGB of extra context memory. It returns (nil, false, nil) when the device has no
// room across all replicas, and an error when Redis cannot answer or holds a reservation
// it cannot parse (the caller then falls back to its own ledger). A non-nil lease renews
// itself until Release.
func (s *SharedState) AcquireVRAM(id string, d int, model string, modelGB, ctxGB, deviceGB float64) (*Lease, bool, error) {
	set := s.vramSet(id, d)
	mh := modelHash(model)
	// SECURITY: an unguessable reservation ID, so no request can renew or release another's (CWE-639).
	member := randHex(16) + "|" + mh + "|" + strconv.FormatInt(milliGB(modelGB, true), 10) + "|" + strconv.FormatInt(milliGB(ctxGB, true), 10)
	ctx, cancel := s.ctx()
	defer cancel()
	got, err := vramAcquireLua.Run(ctx, s.c, []string{set}, member, mh, milliGB(modelGB, true), milliGB(ctxGB, true),
		milliGB(deviceGB, false), leaseTTL.Milliseconds(), maxVRAMLeases).Int()
	switch {
	case err != nil:
		return nil, false, err
	case got == -1:
		return nil, false, ErrSharedVRAMCorrupt
	case got != 1:
		return nil, false, nil
	}
	l := &Lease{s: s, set: set, id: member, what: "memory reservation", stop: make(chan struct{}), done: make(chan struct{})}
	go l.renew()
	return l, true, nil
}

// vramHeld adds up what live reservations hold on device d of node id, the way the script
// does (tests and diagnostics).
func (s *SharedState) vramHeld(id string, d int) (float64, int, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	t, err := s.c.Time(ctx).Result()
	if err != nil {
		return 0, 0, err
	}
	live, err := s.c.ZRangeByScore(ctx, s.vramSet(id, d), &redis.ZRangeBy{Min: "(" + strconv.FormatInt(t.UnixMilli(), 10), Max: "+inf"}).Result()
	if err != nil {
		return 0, 0, err
	}
	weights, ctxSum := map[string]int64{}, int64(0)
	for _, m := range live {
		p := strings.Split(m, "|")
		if len(p) != 4 {
			return 0, 0, ErrSharedVRAMCorrupt
		}
		w, e1 := strconv.ParseInt(p[2], 10, 64)
		k, e2 := strconv.ParseInt(p[3], 10, 64)
		if e1 != nil || e2 != nil {
			return 0, 0, ErrSharedVRAMCorrupt
		}
		weights[p[1]] = max(weights[p[1]], w)
		ctxSum += k
	}
	total := ctxSum
	for _, w := range weights {
		total += w
	}
	return float64(total) / 1000, len(live), nil
}

func (s *SharedState) adminHash() string { return s.prefix + ":nodeadmin" }

// SetAdminState stores an operator state for the node called name (nameRe-checked by the
// caller) and returns the Redis time of the change in ms. ok is false when the hash already
// holds maxAdminStates names and this one is new.
func (s *SharedState) SetAdminState(name, state string) (at int64, ok bool, err error) {
	ctx, cancel := s.ctx()
	defer cancel()
	at, err = adminSetLua.Run(ctx, s.c, []string{s.adminHash()}, name, state, maxAdminStates, adminReadyKeep.Milliseconds()).Int64()
	if err != nil {
		return 0, false, err
	}
	return at, at > 0, nil
}

// AdminStates reads every operator state. Entries that fail validation are skipped and
// counted; more than maxAdminStates entries is an error (the cache keeps its last view).
func (s *SharedState) AdminStates() (map[string]adminMark, int, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	all, err := s.c.HGetAll(ctx, s.adminHash()).Result()
	if err != nil {
		return nil, 0, err
	}
	if len(all) > maxAdminStates {
		// SECURITY: never load more than the cap, even if Redis was filled out of band (CWE-770).
		return nil, 0, errors.New("shared operator states above the cap")
	}
	out, skipped := make(map[string]adminMark, len(all)), 0
	for name, v := range all {
		m := adminMarkRe.FindStringSubmatch(v)
		at, perr := int64(0), error(nil)
		if m != nil {
			at, perr = strconv.ParseInt(m[2], 10, 64)
		}
		// SECURITY: the name is checked again, so Redis content cannot widen what the admin route accepts (CWE-20).
		if m == nil || perr != nil || !nameRe.MatchString(name) {
			skipped++
			continue
		}
		out[name] = adminMark{state: m[1], at: at}
	}
	return out, skipped, nil
}

// applyAdminLocked makes this replica's operator states match Redis. Caller holds r.mu.
// Drains and quarantines are copied; a ready mark removes them and, when it is newer than
// the last one this replica applied, also clears the automatic quarantine of that node.
// The first refresh after start only records ready marks: they predate this replica's own
// health observations.
func (r *Registry) applyAdminLocked(marks map[string]adminMark) {
	first := r.adminCleared == nil
	if first {
		r.adminCleared = map[string]int64{}
	}
	for name := range r.admin {
		if m, has := marks[name]; !has || m.state == StateReady {
			delete(r.admin, name)
		}
	}
	for name, m := range marks {
		switch m.state {
		case StateDraining, StateQuarantined:
			r.admin[name] = m.state
		case StateReady:
			if !first && m.at > r.adminCleared[name] {
				for _, n := range r.Nodes {
					if n.Name == name {
						n.sched.quarantinedUntil, n.Failures = 0, 0
					}
				}
				r.repClearLocked(name) // an admin cleared it on another replica: its record starts again (rank 9a)
			}
			r.adminCleared[name] = max(r.adminCleared[name], m.at)
		}
	}
	// Bounded by the marks Redis still holds (CWE-770).
	for name := range r.adminCleared {
		if _, has := marks[name]; !has {
			delete(r.adminCleared, name)
		}
	}
}

// SetAttachedVRAM turns the shared reservations for attached nodes on or off (GATEWAY_RELAY_SHARED_VRAM, PRC-B-16).
func (r *Registry) SetAttachedVRAM(on bool) {
	r.mu.Lock()
	r.attachedVRAM = on
	r.mu.Unlock()
}
