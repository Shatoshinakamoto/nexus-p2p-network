// shared_registry.go: node registry and job status shared by every gateway replica (Redis).
//
// Purpose: with GATEWAY_REDIS_URL set, a node that registers through replica A can send
// heartbeats through replica B, every replica routes to every registered node, and
// GET /v1/jobs/{id} answers on any replica. Each replica keeps its in-memory Registry as
// a read cache for routing, so the request path makes no Redis round trip, and refreshes
// that cache from Redis every nodeSyncInterval (Registry.Sync). Without Redis nothing in
// this file runs and the gateway behaves exactly as a single replica.
//
// Redis layout (P = GATEWAY_REDIS_PREFIX):
//
//	P:nodes       HASH   node ID -> JSON nodeRecord (fixed at registration)
//	P:nodetok     HASH   SHA-256(node token) -> node ID   (authentication index)
//	P:nodename    HASH   node name -> node ID             (re-registering replaces by name)
//	P:nodemodels  HASH   node ID -> JSON []string         (updated by heartbeats)
//	P:nodeseen    ZSET   node ID -> last heartbeat, Redis server clock (unix seconds)
//	P:nodetrust   HASH   node ID -> trust level set by an admin (trust.go); overrides the
//	                     level in the record, and is deleted with the node, so a node that
//	                     registers again starts at GATEWAY_NODE_TRUST
//	P:job:<h>     STRING JSON job status, expires after jobTTL (h = SHA-256(job ID))
//	P:jobs        ZSET   job ids by last update (unix s), newest 500, for the admin job list (ListJobs)
//
// Inputs and trust boundaries: registration and heartbeat bodies are validated by the
// HTTP handlers (server.go) before they reach this file. Redis is a trusted store, but
// everything read back from it is decoded strictly and validated again (types, lengths,
// ranges, SSRF policy), so a corrupted or tampered record cannot crash the gateway or
// point it at a forbidden address.
//
// Security controls:
//   - CWE-256 / NIST IA-5(1): only SHA-256 digests of node tokens are stored, never tokens.
//   - CWE-345: the token index must agree with the record's own digest before a node is
//     accepted as authenticated.
//   - CWE-362 / NIST SC-5: register, heartbeat, remove and prune are Lua scripts, so they
//     run atomically on the Redis clock and replicas cannot interleave half-written records.
//   - CWE-770: the shared registry holds at most maxSharedNodes nodes; registration past
//     the cap is refused, which also bounds the size of every snapshot.
//   - CWE-918: endpoints read back from Redis pass CheckEndpoint again before they enter
//     the routing cache.
//   - CWE-807 / NIST AC-4: a node's trust level is written only by a gateway (registration,
//     admin change) and re-checked against the allow-list when read; a record with an unknown
//     level is skipped, so it gets no traffic at all.
//   - CWE-74: request-derived job IDs are hashed into key names (SharedState.name).
//   - Fail closed (CWE-636, ASVS V1.14): if Redis cannot confirm a registration, heartbeat
//     or removal, the request fails with 503 instead of creating state that only one
//     replica knows. Routing keeps using the last good cache during an outage.
//
// Dependency: github.com/redis/go-redis/v9 (see shared.go). The Lua scripts use the
// cjson library that Redis (and miniredis, used by the tests) bundles.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// maxSharedNodes caps the shared registry (CWE-770). It is far above any expected
	// deployment and bounds the size of a full snapshot to a few megabytes.
	maxSharedNodes = 10000
	// jobTTL is how long a finished or abandoned job's status stays readable on other
	// replicas. Job status is for polling progress, not an audit record.
	jobTTL = time.Hour
	// nodeSyncInterval is the longest a replica's routing cache lags behind Redis.
	nodeSyncInterval = 2 * time.Second
	// maxJobRecordBytes bounds a job record read back from Redis (CWE-770).
	maxJobRecordBytes = 16 << 10
	// jobWritePause is how long job-status writes are skipped after one fails.
	jobWritePause = 5 * time.Second
)

var (
	// ErrNodeGone means Redis no longer has the node (removed or re-registered through
	// another replica). The handler answers 401 so the node registers again.
	ErrNodeGone = errors.New("node is no longer registered")
	// ErrRegistryFull means the shared registry is at maxSharedNodes.
	ErrRegistryFull = errors.New("node registry is full")

	storedNodeIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sha256HexRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// nodeRecord is the immutable part of a node as stored in Redis.
type nodeRecord struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Endpoint    string  `json:"endpoint"`
	TokenHash   string  `json:"token_hash"`
	VRAMGB      float64 `json:"vram_gb"`
	RAMGB       float64 `json:"ram_gb"`
	CPUCores    int     `json:"cpu_cores"`
	AcceptsGzip bool    `json:"accepts_gzip"`
	// Trust is the level the registering gateway gave the node (GATEWAY_NODE_TRUST). Empty in
	// records written before trust levels; Registry.mergeShared then uses this replica's
	// GATEWAY_NODE_TRUST.
	Trust string `json:"trust,omitempty"`
	// JobLimit and RatePerMin carry the HTTP-registered node's own limits across Redis replicas (PRC-F-30).
	JobLimit   int     `json:"job_limit,omitempty"`
	RatePerMin float64 `json:"rate_per_min,omitempty"`
	// StageEngines is the head's advertised split-session engines (ADR-038 E5); empty in older records = C++.
	StageEngines []string `json:"stage_engines,omitempty"`
	// ModelLicences carries node-advertised licence terms (ADR-056 P4, narrow-only).
	ModelLicences map[string]string `json:"model_licences,omitempty"`
}

// sharedNode is one node as read from Redis.
type sharedNode struct {
	rec    nodeRecord
	models []string
	seen   float64 // last heartbeat on the Redis clock (unix seconds); 0 when missing
	// trust is the level in force: the admin override from P:nodetrust when there is one,
	// else rec.Trust ("" for a record from before trust levels).
	trust string
}

// nodeLuaPrelude is shared by every node script. KEYS are always, in order:
// [1] P:nodes, [2] P:nodetok, [3] P:nodename, [4] P:nodemodels, [5] P:nodeseen,
// [6] P:nodetrust.
// drop(id) removes a node and the index entries that still point to it; an index entry
// that already points to a newer registration is left alone.
const nodeLuaPrelude = `
local function now()
  local t = redis.call('TIME')
  return tonumber(t[1]) + tonumber(t[2]) / 1000000
end
local function drop(id)
  local rec = redis.call('HGET', KEYS[1], id)
  if rec then
    local ok, d = pcall(cjson.decode, rec)
    if ok and type(d) == 'table' then
      if type(d.token_hash) == 'string' and redis.call('HGET', KEYS[2], d.token_hash) == id then
        redis.call('HDEL', KEYS[2], d.token_hash)
      end
      if type(d.name) == 'string' and redis.call('HGET', KEYS[3], d.name) == id then
        redis.call('HDEL', KEYS[3], d.name)
      end
    end
  end
  redis.call('HDEL', KEYS[1], id)
  redis.call('HDEL', KEYS[4], id)
  redis.call('ZREM', KEYS[5], id)
  redis.call('HDEL', KEYS[6], id)
end
`

// nodeRegisterLua replaces any node with the same name, enforces the cap and stores the
// new node. ARGV: [1] id, [2] name, [3] token digest, [4] record JSON, [5] models JSON,
// [6] cap. Returns {1, seen} or {0, ""} when the registry is full.
var nodeRegisterLua = redis.NewScript(nodeLuaPrelude + `
local old = redis.call('HGET', KEYS[3], ARGV[2])
if old then drop(old) end
if redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[6]) then return {0, ''} end
local t = now()
redis.call('HSET', KEYS[1], ARGV[1], ARGV[4])
redis.call('HSET', KEYS[2], ARGV[3], ARGV[1])
redis.call('HSET', KEYS[3], ARGV[2], ARGV[1])
redis.call('HSET', KEYS[4], ARGV[1], ARGV[5])
redis.call('ZADD', KEYS[5], string.format('%.6f', t), ARGV[1])
return {1, string.format('%.6f', t)}
`)

// nodeHeartbeatLua marks a node alive and optionally updates models and the node's own limits (PRC-F-30).
// ARGV: [1] id, [2] "1" to replace the model list, [3] models JSON, [4] job_limit (0 = keep),
// [5] rate_per_min (0 = keep). Returns {1, seen}, or {0, ""} when the node no longer exists.
var nodeHeartbeatLua = redis.NewScript(nodeLuaPrelude + `
local rec = redis.call('HGET', KEYS[1], ARGV[1])
if not rec then return {0, ''} end
local t = now()
redis.call('ZADD', KEYS[5], string.format('%.6f', t), ARGV[1])
if ARGV[2] == '1' then redis.call('HSET', KEYS[4], ARGV[1], ARGV[3]) end
local jl = tonumber(ARGV[4]) or 0
local rpm = tonumber(ARGV[5]) or 0
if jl > 0 or rpm > 0 then
  local ok, d = pcall(cjson.decode, rec)
  if ok and type(d) == 'table' then
    if jl > 0 then d.job_limit = jl end
    if rpm > 0 then d.rate_per_min = rpm end
    redis.call('HSET', KEYS[1], ARGV[1], cjson.encode(d))
  end
end
return {1, string.format('%.6f', t)}
`)

// nodeTrustLua stores an admin's trust level for an existing node. ARGV: [1] id, [2] level
// (already allow-listed by the caller). Returns 1, or 0 when the node no longer exists, so a
// level is never stored for a node that is gone (it would apply to nothing, and drop would
// not clean it up).
var nodeTrustLua = redis.NewScript(nodeLuaPrelude + `
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 0 then return 0 end
redis.call('HSET', KEYS[6], ARGV[1], ARGV[2])
return 1
`)

// nodeRemoveLua deletes one node. ARGV: [1] id. Returns 1 when it existed.
var nodeRemoveLua = redis.NewScript(nodeLuaPrelude + `
local existed = redis.call('HEXISTS', KEYS[1], ARGV[1])
drop(ARGV[1])
return existed
`)

// nodePruneLua deletes up to 1000 nodes whose last heartbeat is older than ARGV[1]
// seconds on the Redis clock. Returns the number removed.
var nodePruneLua = redis.NewScript(nodeLuaPrelude + `
local cutoff = now() - tonumber(ARGV[1])
local ids = redis.call('ZRANGEBYSCORE', KEYS[5], '-inf', '(' .. string.format('%.6f', cutoff), 'LIMIT', 0, 1000)
for _, id in ipairs(ids) do drop(id) end
return #ids
`)

func (s *SharedState) nodeKeys() []string {
	p := s.prefix
	return []string{p + ":nodes", p + ":nodetok", p + ":nodename", p + ":nodemodels", p + ":nodeseen", p + ":nodetrust"}
}

// parseSeen decodes a {flag, seen} script reply.
func parseSeen(res []any) (bool, float64, error) {
	if len(res) != 2 {
		return false, 0, errors.New("unexpected script reply")
	}
	flag, _ := res[0].(int64)
	if flag != 1 {
		return false, 0, nil
	}
	str, _ := res[1].(string)
	seen, err := strconv.ParseFloat(str, 64)
	if err != nil || seen <= 0 || math.IsInf(seen, 0) {
		return false, 0, errors.New("bad timestamp from Redis")
	}
	return true, seen, nil
}

// RegisterNode stores n (which already has ID and TokenHash) and replaces any node with
// the same name. It returns the Redis-clock registration time, or ErrRegistryFull.
func (s *SharedState) RegisterNode(n *Node, capacity int) (float64, error) {
	rec, err := json.Marshal(nodeRecord{ID: n.ID, Name: n.Name, Kind: n.Kind, Endpoint: n.Endpoint, TokenHash: n.TokenHash,
		VRAMGB: n.VRAMGB, RAMGB: n.RAMGB, CPUCores: n.CPUCores, AcceptsGzip: n.AcceptsGzip, Trust: n.Trust().String(),
		JobLimit: n.JobLimit, RatePerMin: n.RatePerMin, StageEngines: n.StageEngines, ModelLicences: n.ModelLicences})
	if err != nil {
		return 0, err
	}
	models, err := json.Marshal(nonNil(n.Models))
	if err != nil {
		return 0, err
	}
	ctx, cancel := s.ctx()
	defer cancel()
	res, err := nodeRegisterLua.Run(ctx, s.c, s.nodeKeys(), n.ID, n.Name, n.TokenHash, rec, models, capacity).Slice()
	if err != nil {
		return 0, err
	}
	ok, seen, err := parseSeen(res)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrRegistryFull
	}
	return seen, nil
}

// SetNodeTrust stores an admin's level for node id, so every replica routes by it after its
// next sync. found is false when Redis no longer has the node.
func (s *SharedState) SetNodeTrust(id string, t Trust) (found bool, err error) {
	if !storedNodeIDRe.MatchString(id) {
		return false, nil
	}
	ctx, cancel := s.ctx()
	defer cancel()
	n, err := nodeTrustLua.Run(ctx, s.c, s.nodeKeys(), id, t.String()).Int()
	return n == 1, err
}

// HeartbeatNode records a heartbeat for id. models == nil keeps the stored list.
// alive is false when the node no longer exists in Redis.
func (s *SharedState) HeartbeatNode(id string, models []string) (seen float64, alive bool, err error) {
	return s.HeartbeatNodeLimits(id, models, 0, 0)
}

// HeartbeatNodeLimits records a heartbeat and optionally updates the node's own job limits (PRC-F-30).
// Values <= 0 leave the stored limit unchanged.
func (s *SharedState) HeartbeatNodeLimits(id string, models []string, jobLimit int, ratePerMin float64) (seen float64, alive bool, err error) {
	flag, payload := "0", []byte("[]")
	if models != nil {
		flag = "1"
		if payload, err = json.Marshal(models); err != nil {
			return 0, false, err
		}
	}
	if jobLimit < 0 || jobLimit > maxNodeJobLimit {
		return 0, false, errors.New("job_limit out of range")
	}
	if math.IsNaN(ratePerMin) || math.IsInf(ratePerMin, 0) || ratePerMin < 0 || ratePerMin > maxNodeRatePerMin || ratePerMin != math.Trunc(ratePerMin) {
		return 0, false, errors.New("rate_per_min out of range")
	}
	ctx, cancel := s.ctx()
	defer cancel()
	res, err := nodeHeartbeatLua.Run(ctx, s.c, s.nodeKeys(), id, flag, payload, jobLimit, int(ratePerMin)).Slice()
	if err != nil {
		return 0, false, err
	}
	alive, seen, err = parseSeen(res)
	return seen, alive, err
}

// RemoveNode deletes id; reports whether it existed.
func (s *SharedState) RemoveNode(id string) (bool, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	n, err := nodeRemoveLua.Run(ctx, s.c, s.nodeKeys(), id).Int64()
	return n == 1, err
}

// PruneNodes deletes nodes with no heartbeat for maxAgeSec seconds.
func (s *SharedState) PruneNodes(maxAgeSec float64) (int, error) {
	if !(maxAgeSec > 0) || math.IsInf(maxAgeSec, 0) {
		return 0, errors.New("invalid prune age")
	}
	ctx, cancel := s.ctx()
	defer cancel()
	n, err := nodePruneLua.Run(ctx, s.c, s.nodeKeys(), strconv.FormatFloat(maxAgeSec, 'f', 3, 64)).Int64()
	return int(n), err
}

// NodeIDByTokenHash resolves a token digest to a node ID ("" when unknown).
// SECURITY: a hash-table lookup on the digest gives no timing oracle on the token itself.
func (s *SharedState) NodeIDByTokenHash(digest string) (string, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	id, err := s.c.HGet(ctx, s.prefix+":nodetok", digest).Result()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	return id, err
}

// redisNow converts a TIME reply to unix seconds.
func redisNow(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

// FetchNode loads one node and the Redis clock. It returns nil (no error) when the node
// does not exist, and an error when the stored record fails validation.
func (s *SharedState) FetchNode(id string, rule nodeAddrRule) (*sharedNode, float64, error) {
	if !storedNodeIDRe.MatchString(id) {
		return nil, 0, errors.New("invalid node id in Redis")
	}
	k := s.nodeKeys()
	ctx, cancel := s.ctx()
	defer cancel()
	pipe := s.c.TxPipeline()
	tm := pipe.Time(ctx)
	rec := pipe.HGet(ctx, k[0], id)
	models := pipe.HGet(ctx, k[3], id)
	seen := pipe.ZScore(ctx, k[4], id)
	trust := pipe.HGet(ctx, k[5], id)
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, 0, err
	}
	now := redisNow(tm.Val())
	if errors.Is(rec.Err(), redis.Nil) {
		return nil, now, nil
	}
	sn, err := decodeSharedNode(id, rec.Val(), models.Val(), seen.Val(), trust.Val(), rule)
	if err != nil {
		return nil, now, err
	}
	return sn, now, nil
}

// SnapshotNodes loads every shared node in one MULTI/EXEC (a consistent view) plus the
// Redis clock. Records that fail validation are skipped and logged by the caller.
func (s *SharedState) SnapshotNodes(rule nodeAddrRule) (nodes []*sharedNode, now float64, skipped int, err error) {
	k := s.nodeKeys()
	ctx, cancel := s.ctx()
	defer cancel()
	pipe := s.c.TxPipeline()
	tm := pipe.Time(ctx)
	recs := pipe.HGetAll(ctx, k[0])
	models := pipe.HGetAll(ctx, k[3])
	seen := pipe.ZRangeWithScores(ctx, k[4], 0, -1)
	trusts := pipe.HGetAll(ctx, k[5])
	if _, err = pipe.Exec(ctx); err != nil {
		return nil, 0, 0, err
	}
	now = redisNow(tm.Val())
	seenBy := make(map[string]float64, len(seen.Val()))
	for _, z := range seen.Val() {
		if id, ok := z.Member.(string); ok {
			seenBy[id] = z.Score
		}
	}
	all := recs.Val()
	if len(all) > maxSharedNodes {
		// SECURITY: never load more than the cap, even if Redis was filled out of band (CWE-770).
		return nil, now, 0, fmt.Errorf("shared registry holds %d nodes, above the cap of %d", len(all), maxSharedNodes)
	}
	mods, levels := models.Val(), trusts.Val()
	for id, raw := range all {
		sn, derr := decodeSharedNode(id, raw, mods[id], seenBy[id], levels[id], rule)
		if derr != nil {
			skipped++
			continue
		}
		nodes = append(nodes, sn)
	}
	return nodes, now, skipped, nil
}

// decodeSharedNode parses and re-validates one node read from Redis. The checks mirror
// the registration handler, so Redis content can never widen what the HTTP API accepts.
// override is the admin level from P:nodetrust ("" when none).
func decodeSharedNode(id, raw, modelsRaw string, seen float64, override string, rule nodeAddrRule) (*sharedNode, error) {
	var rec nodeRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, errors.New("corrupt node record in Redis")
	}
	switch {
	case rec.ID != id || !storedNodeIDRe.MatchString(rec.ID):
		return nil, errors.New("node record id mismatch")
	case !nameRe.MatchString(rec.Name):
		return nil, errors.New("invalid node name in Redis")
	case rec.Kind != "gpu" && rec.Kind != "cpu" && rec.Kind != "distributed":
		return nil, errors.New("invalid node kind in Redis")
	case !sha256HexRe.MatchString(rec.TokenHash):
		return nil, errors.New("invalid token digest in Redis")
	case !(rec.VRAMGB >= 0 && rec.VRAMGB <= 4096) || !(rec.RAMGB >= 0 && rec.RAMGB <= 65536) || rec.CPUCores < 0 || rec.CPUCores > 4096:
		return nil, errors.New("node hardware values out of range in Redis")
	case rec.JobLimit < 0 || rec.JobLimit > maxNodeJobLimit:
		return nil, errors.New("node job_limit out of range in Redis")
	case rec.RatePerMin < 0 || rec.RatePerMin > maxNodeRatePerMin || math.IsNaN(rec.RatePerMin) || math.IsInf(rec.RatePerMin, 0) || rec.RatePerMin != math.Trunc(rec.RatePerMin):
		return nil, errors.New("node rate_per_min out of range in Redis")
	}
	// SECURITY: a level that is not exactly one of the allow-listed names makes the whole
	// record invalid, so the node gets no traffic (fail closed, CWE-20, CWE-636). Mapping it
	// to some level instead could route sensitive prompts by a value nobody set.
	if _, ok := ParseTrust(rec.Trust); rec.Trust != "" && !ok {
		return nil, errors.New("invalid node trust level in Redis")
	}
	if _, ok := ParseTrust(override); override != "" && !ok {
		return nil, errors.New("invalid node trust override in Redis")
	}
	level := rec.Trust
	if override != "" {
		level = override
	}
	// SECURITY: the endpoint rule runs again on every record read from Redis, so a node that was stored before the rule
	// got stricter, or by another program, is judged like a new registration (CWE-918).
	ep, msg := rule.check(rec.Endpoint)
	if msg != "" {
		return nil, errors.New("node endpoint in Redis rejected: " + msg)
	}
	rec.Endpoint = ep
	models := []string{}
	if modelsRaw != "" {
		var l []string
		if err := json.Unmarshal([]byte(modelsRaw), &l); err != nil || len(l) > 256 {
			return nil, errors.New("invalid model list in Redis")
		}
		for _, m := range l {
			if len(m) >= 200 {
				return nil, errors.New("invalid model list in Redis")
			}
		}
		models = l
	}
	if rec.ModelLicences != nil {
		rawML := make(Map, len(rec.ModelLicences))
		for k, v := range rec.ModelLicences {
			rawML[k] = v
		}
		normML, mlErr := parseNodeModelLicences(rawML)
		if mlErr != nil {
			return nil, errors.New("invalid model_licences in Redis")
		}
		rec.ModelLicences = normML
	}
	if math.IsNaN(seen) || math.IsInf(seen, 0) || seen < 0 {
		seen = 0
	}
	return &sharedNode{rec: rec, models: models, seen: seen, trust: level}, nil
}

// jobRecord is a job's public status plus its owner, for the ownership check on read.
type jobRecord struct {
	Owner string `json:"owner"`
	Job   Map    `json:"job"`
}

// jobIndexMax bounds the admin job index (CWE-770); the job records themselves expire after jobTTL.
const jobIndexMax = 500

// PutJob stores a job's public status for jobTTL and notes it in the job index (newest by last update).
func (s *SharedState) PutJob(id, owner string, pub Map) error {
	b, err := json.Marshal(jobRecord{Owner: owner, Job: pub})
	if err != nil {
		return err
	}
	ctx, cancel := s.ctx()
	defer cancel()
	now := time.Now()
	idx := s.prefix + ":jobs"
	pipe := s.c.Pipeline()
	pipe.Set(ctx, s.name("job", id), b, jobTTL)
	pipe.ZAdd(ctx, idx, redis.Z{Score: float64(now.Unix()), Member: id})
	pipe.ZRemRangeByRank(ctx, idx, 0, -jobIndexMax-1) // keep the newest jobIndexMax
	pipe.ZRemRangeByScore(ctx, idx, "-inf", strconv.FormatInt(now.Add(-jobTTL).Unix(), 10))
	pipe.Expire(ctx, idx, jobTTL)
	_, err = pipe.Exec(ctx)
	return err
}

// ListJobs returns up to n of the newest jobs of every replica, newest first, each with its owner and the
// seconds since its last update. Records that expired or fail the integrity checks of GetJob are skipped.
func (s *SharedState) ListJobs(n int) ([]Map, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	zs, err := s.c.ZRevRangeWithScores(ctx, s.prefix+":jobs", 0, int64(n)-1).Result()
	if err != nil {
		return nil, err
	}
	out := make([]Map, 0, len(zs))
	now := time.Now().Unix()
	for _, z := range zs {
		id, _ := z.Member.(string)
		b, err := s.c.Get(ctx, s.name("job", id)).Bytes()
		if err != nil || len(b) > maxJobRecordBytes {
			continue // expired between the two calls, or oversized: skip
		}
		var rec jobRecord
		if json.Unmarshal(b, &rec) != nil || rec.Owner == "" || rec.Job == nil {
			continue
		}
		if jid, _ := rec.Job["id"].(string); jid != id { // SECURITY: the record must describe the job asked for (CWE-345)
			continue
		}
		rec.Job["owner_key_id"] = rec.Owner
		rec.Job["updated_s"] = max(0, now-int64(z.Score))
		out = append(out, rec.Job)
	}
	return out, nil
}

// GetJob returns a job's owner and public status (pub == nil when unknown or expired).
func (s *SharedState) GetJob(id string) (owner string, pub Map, err error) {
	ctx, cancel := s.ctx()
	defer cancel()
	b, err := s.c.Get(ctx, s.name("job", id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if len(b) > maxJobRecordBytes {
		return "", nil, errors.New("job record in Redis too large")
	}
	var rec jobRecord
	if json.Unmarshal(b, &rec) != nil || rec.Owner == "" || rec.Job == nil {
		return "", nil, errors.New("corrupt job record in Redis")
	}
	// SECURITY: the stored status must describe the job that was asked for (CWE-345).
	if jid, _ := rec.Job["id"].(string); jid != id {
		return "", nil, errors.New("job record id mismatch")
	}
	return rec.Owner, rec.Job, nil
}
