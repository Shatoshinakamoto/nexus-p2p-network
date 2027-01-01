// =============================================================================
// File: P2P-AI-Gateways/Go/internal/fairqueue/fairqueue.go
// Purpose: Multi-session Deficit Round Robin (DRR) fair worker scheduler and
//          stage-replacement session-migration checkpoint envelope validator
//          (NEXT_TODO.md:397, 398).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, crypto/subtle,
//            encoding/binary, encoding/hex, errors, fmt, strings, sync)
//   - fails: ErrInvalidConfig, ErrInvalidID, ErrInvalidWeight, ErrInvalidCost,
//            ErrDuplicateTask, ErrQueueFull, ErrTenantLimit, ErrSessionLimit,
//            ErrTenantNotFound, ErrSessionNotFound, ErrTenantMismatch,
//            ErrSessionMismatch, ErrPlanMismatch, ErrStageMismatch,
//            ErrLayerRangeMismatch, ErrPeerConflict, ErrPeerRevoked,
//            ErrStaleEpoch, ErrStaleSequence, ErrEnvelopeExpired, ErrInvalidTTL,
//            ErrPayloadTooLarge, ErrInvalidDigest, ErrChecksumMismatch
//   - provide: Config, DefaultConfig, Task, TenantStats, GlobalStats, Scheduler,
//              New, CheckpointEnvelope, MigrationContext, MigrationLimits,
//              DefaultMigrationLimits, SealPayload, ValidateMigrationEnvelope,
//              ComputeEnvelopeDigest
//
// Security:
//   - CWE-20: strict ASCII allow-list for tenant/session/plan/peer/task IDs,
//     64-hex lowercase SHA-256 validation, positive cost and non-negative sizes.
//   - CWE-400: hard caps on tenant count, sessions per tenant, queue depth per
//     session, total queued tasks, single task cost, carried deficit credit,
//     payload bytes, and checkpoint size.
//   - CWE-639 / CWE-362 / CWE-345: tenant-scoped session cancellation and
//     migration validation, strict monotonic epoch & sequence fencing, revoked
//     peer checks, and constant-time SHA-256 payload integrity verification.
// =============================================================================

package fairqueue

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const (
	ckptDigestDomain = "P2P-AI-FAIRQUEUE-CKPT-V1"

	// MaxIDLen caps identifier fields.
	MaxIDLen = 128
	// MaxWeight caps tenant DRR weight.
	MaxWeight = 64
	// MaxQuantumLimit caps DRR base quantum (CWE-400).
	MaxQuantumLimit int64 = 1 << 24
	// MaxTenantsLimit hard-caps registered tenants.
	MaxTenantsLimit = 4096
	// MaxSessionsPerTenantLimit hard-caps concurrent sessions per tenant.
	MaxSessionsPerTenantLimit = 1024
	// MaxQueuePerSessionLimit hard-caps queued tasks per session.
	MaxQueuePerSessionLimit = 4096
	// MaxTotalQueuedLimit hard-caps total queued tasks across scheduler.
	MaxTotalQueuedLimit = 65536
	// MaxCostLimit hard-caps single task cost.
	MaxCostLimit int64 = 1 << 30
	// MaxStagesLimit hard-caps pipeline stages.
	MaxStagesLimit = 64
	// MaxLayersLimit hard-caps model layers.
	MaxLayersLimit = 4096
	// MaxCheckpointBytesLimit hard-caps checkpoint KV payload (512 MiB).
	MaxCheckpointBytesLimit int64 = 512 << 20
	// MaxTTLMSLimit hard-caps migration envelope TTL (15 min).
	MaxTTLMSLimit int64 = 15 * 60 * 1000
	// MaxRevokedPeersLimit hard-caps revoked peer entries per context.
	MaxRevokedPeersLimit = 1024
)

var (
	ErrInvalidConfig      = errors.New("fairqueue: invalid config")
	ErrInvalidID          = errors.New("fairqueue: invalid identifier")
	ErrInvalidWeight      = errors.New("fairqueue: invalid tenant weight")
	ErrInvalidCost        = errors.New("fairqueue: invalid task cost")
	ErrDuplicateTask      = errors.New("fairqueue: duplicate task id")
	ErrQueueFull          = errors.New("fairqueue: queue capacity exceeded")
	ErrTenantLimit        = errors.New("fairqueue: tenant limit exceeded")
	ErrSessionLimit       = errors.New("fairqueue: session limit exceeded")
	ErrTenantNotFound     = errors.New("fairqueue: tenant not found")
	ErrSessionNotFound    = errors.New("fairqueue: session not found")
	ErrTenantMismatch     = errors.New("fairqueue: tenant isolation mismatch")
	ErrSessionMismatch    = errors.New("fairqueue: session mismatch")
	ErrPlanMismatch       = errors.New("fairqueue: plan mismatch")
	ErrStageMismatch      = errors.New("fairqueue: stage mismatch")
	ErrLayerRangeMismatch = errors.New("fairqueue: layer range mismatch")
	ErrPeerConflict       = errors.New("fairqueue: source and target peer must differ")
	ErrPeerRevoked        = errors.New("fairqueue: peer is revoked")
	ErrStaleEpoch         = errors.New("fairqueue: stale migration epoch")
	ErrStaleSequence      = errors.New("fairqueue: stale migration sequence")
	ErrEnvelopeExpired    = errors.New("fairqueue: checkpoint envelope expired")
	ErrInvalidTTL         = errors.New("fairqueue: invalid envelope ttl")
	ErrPayloadTooLarge    = errors.New("fairqueue: checkpoint payload exceeds limit")
	ErrInvalidDigest      = errors.New("fairqueue: invalid sha256 digest")
	ErrChecksumMismatch   = errors.New("fairqueue: payload checksum mismatch")
)

// Config defines bounds and quantum parameters for the DRR scheduler.
type Config struct {
	Quantum              int64
	MaxTenants           int
	MaxSessionsPerTenant int
	MaxQueuePerSession   int
	MaxTotalQueued       int
	MaxCost              int64
	MaxPayloadBytes      int64
	MaxDeficitMultiplier int64
}

// DefaultConfig returns bounded DRR defaults safe against resource exhaustion.
func DefaultConfig() Config {
	return Config{
		Quantum:              1024,
		MaxTenants:           64,
		MaxSessionsPerTenant: 16,
		MaxQueuePerSession:   64,
		MaxTotalQueued:       4096,
		MaxCost:              1 << 20,
		MaxPayloadBytes:      64 << 20,
		MaxDeficitMultiplier: 4,
	}
}

func validateConfig(c Config) error {
	if c.Quantum <= 0 || c.Quantum > MaxQuantumLimit {
		return fmt.Errorf("%w: quantum out of range", ErrInvalidConfig)
	}
	if c.MaxTenants <= 0 || c.MaxTenants > MaxTenantsLimit {
		return fmt.Errorf("%w: max tenants out of range", ErrInvalidConfig)
	}
	if c.MaxSessionsPerTenant <= 0 || c.MaxSessionsPerTenant > MaxSessionsPerTenantLimit {
		return fmt.Errorf("%w: max sessions per tenant out of range", ErrInvalidConfig)
	}
	if c.MaxQueuePerSession <= 0 || c.MaxQueuePerSession > MaxQueuePerSessionLimit {
		return fmt.Errorf("%w: max queue per session out of range", ErrInvalidConfig)
	}
	if c.MaxTotalQueued <= 0 || c.MaxTotalQueued > MaxTotalQueuedLimit {
		return fmt.Errorf("%w: max total queued out of range", ErrInvalidConfig)
	}
	if c.MaxCost <= 0 || c.MaxCost > MaxCostLimit {
		return fmt.Errorf("%w: max cost out of range", ErrInvalidConfig)
	}
	if c.MaxPayloadBytes <= 0 || c.MaxPayloadBytes > MaxCheckpointBytesLimit {
		return fmt.Errorf("%w: max payload bytes out of range", ErrInvalidConfig)
	}
	if c.MaxDeficitMultiplier <= 0 || c.MaxDeficitMultiplier > 16 {
		return fmt.Errorf("%w: max deficit multiplier out of range", ErrInvalidConfig)
	}
	return nil
}

// Task represents one bounded unit of session work scheduled via DRR.
type Task struct {
	ID           string
	TenantID     string
	SessionID    string
	Cost         int64
	PayloadBytes int64
	EnqueuedAtMS int64
}

// TenantStats reports tenant-scoped queue depth and fairness accounting.
type TenantStats struct {
	TenantID       string
	Weight         int
	Queued         int
	ActiveSessions int
	Deficit        int64
	ServedTasks    uint64
	ServedCost     int64
}

// GlobalStats reports aggregate scheduler occupancy without cross-tenant IDs.
type GlobalStats struct {
	TotalQueued int
	TenantCount int
	ServedTasks uint64
	ServedCost  int64
}

type sessionQueue struct {
	sessionID string
	tasks     []Task
}

type tenantState struct {
	tenantID    string
	weight      int
	deficit     int64
	sessions    map[string]*sessionQueue
	sessionRing []string
	sessCursor  int
	queued      int
	servedTasks uint64
	servedCost  int64
}

// Scheduler implements weighted Deficit Round Robin across isolated tenants
// and nested round-robin across sessions within each tenant.
type Scheduler struct {
	mu           sync.Mutex
	cfg          Config
	tenants      map[string]*tenantState
	tenantRing   []string
	tenantCursor int
	activeIDs    map[string]struct{}
	totalQueued  int
	servedTasks  uint64
	servedCost   int64
}

// New constructs a validated DRR Scheduler.
func New(cfg Config) (*Scheduler, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	return &Scheduler{
		cfg:       cfg,
		tenants:   make(map[string]*tenantState),
		activeIDs: make(map[string]struct{}),
	}, nil
}

// RegisterTenant pre-registers a tenant with an explicit DRR weight in [1, MaxWeight].
func (s *Scheduler) RegisterTenant(tenantID string, weight int) error {
	if err := validateID(tenantID); err != nil {
		return err
	}
	if weight <= 0 || weight > MaxWeight {
		return ErrInvalidWeight
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.tenants[tenantID]; ok {
		existing.weight = weight
		return nil
	}
	if len(s.tenants) >= s.cfg.MaxTenants {
		return ErrTenantLimit
	}
	s.tenants[tenantID] = &tenantState{
		tenantID: tenantID,
		weight:   weight,
		sessions: make(map[string]*sessionQueue),
	}
	s.tenantRing = append(s.tenantRing, tenantID)
	return nil
}

// Enqueue admits a task under tenant, session, cost, and global bounds.
func (s *Scheduler) Enqueue(task Task) error {
	if err := validateID(task.ID); err != nil {
		return err
	}
	if err := validateID(task.TenantID); err != nil {
		return err
	}
	if err := validateID(task.SessionID); err != nil {
		return err
	}
	if task.EnqueuedAtMS < 0 {
		return ErrInvalidCost
	}
	if task.PayloadBytes < 0 || task.PayloadBytes > s.cfg.MaxPayloadBytes {
		return ErrPayloadTooLarge
	}
	if task.Cost <= 0 || task.Cost > s.cfg.MaxCost {
		return ErrInvalidCost
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.activeIDs[task.ID]; dup {
		return ErrDuplicateTask
	}
	if s.totalQueued >= s.cfg.MaxTotalQueued {
		return ErrQueueFull
	}

	ts, ok := s.tenants[task.TenantID]
	if !ok {
		if len(s.tenants) >= s.cfg.MaxTenants {
			return ErrTenantLimit
		}
		ts = &tenantState{
			tenantID: task.TenantID,
			weight:   1,
			sessions: make(map[string]*sessionQueue),
		}
		s.tenants[task.TenantID] = ts
		s.tenantRing = append(s.tenantRing, task.TenantID)
	}

	maxAllowedDeficit := s.cfg.Quantum * int64(ts.weight) * s.cfg.MaxDeficitMultiplier
	if task.Cost > maxAllowedDeficit {
		return fmt.Errorf("%w: task cost exceeds bounded deficit cap", ErrInvalidCost)
	}

	sq, ok := ts.sessions[task.SessionID]
	if !ok {
		if len(ts.sessions) >= s.cfg.MaxSessionsPerTenant {
			return ErrSessionLimit
		}
		sq = &sessionQueue{
			sessionID: task.SessionID,
			tasks:     make([]Task, 0, minInt(8, s.cfg.MaxQueuePerSession)),
		}
		ts.sessions[task.SessionID] = sq
		ts.sessionRing = append(ts.sessionRing, task.SessionID)
	}
	if len(sq.tasks) >= s.cfg.MaxQueuePerSession {
		return ErrQueueFull
	}

	sq.tasks = append(sq.tasks, task)
	ts.queued++
	s.totalQueued++
	s.activeIDs[task.ID] = struct{}{}
	return nil
}

// Dequeue selects the next task using weighted DRR across tenants and nested
// round-robin across sessions within the selected tenant.
func (s *Scheduler) Dequeue() (Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.totalQueued == 0 || len(s.tenantRing) == 0 {
		return Task{}, false
	}

	maxRounds := len(s.tenantRing) * int(s.cfg.MaxDeficitMultiplier+1)
	for round := 0; round < maxRounds; round++ {
		if s.tenantCursor >= len(s.tenantRing) {
			s.tenantCursor = 0
		}
		tid := s.tenantRing[s.tenantCursor]
		s.tenantCursor = (s.tenantCursor + 1) % len(s.tenantRing)

		ts := s.tenants[tid]
		if ts == nil || ts.queued == 0 || len(ts.sessionRing) == 0 {
			if ts != nil {
				ts.deficit = 0
			}
			continue
		}

		maxCredit := s.cfg.Quantum * int64(ts.weight) * s.cfg.MaxDeficitMultiplier
		ts.deficit += s.cfg.Quantum * int64(ts.weight)
		if ts.deficit > maxCredit {
			ts.deficit = maxCredit
		}

		if task, ok := dequeueSessionLocked(ts); ok {
			ts.deficit -= task.Cost
			ts.queued--
			ts.servedTasks++
			ts.servedCost += task.Cost
			if ts.queued == 0 {
				ts.deficit = 0
			}
			s.totalQueued--
			s.servedTasks++
			s.servedCost += task.Cost
			delete(s.activeIDs, task.ID)
			return task, true
		}
	}
	return Task{}, false
}

func dequeueSessionLocked(ts *tenantState) (Task, bool) {
	n := len(ts.sessionRing)
	for i := 0; i < n; i++ {
		if ts.sessCursor >= len(ts.sessionRing) {
			ts.sessCursor = 0
		}
		sid := ts.sessionRing[ts.sessCursor]
		ts.sessCursor = (ts.sessCursor + 1) % len(ts.sessionRing)

		sq := ts.sessions[sid]
		if sq == nil || len(sq.tasks) == 0 {
			continue
		}
		head := sq.tasks[0]
		if head.Cost > ts.deficit {
			continue
		}
		copy(sq.tasks, sq.tasks[1:])
		sq.tasks = sq.tasks[:len(sq.tasks)-1]
		if len(sq.tasks) == 0 {
			delete(ts.sessions, sid)
			removeString(&ts.sessionRing, sid)
			if len(ts.sessionRing) == 0 {
				ts.sessCursor = 0
			} else {
				ts.sessCursor %= len(ts.sessionRing)
			}
		}
		return head, true
	}
	return Task{}, false
}

// CancelSession removes all queued tasks for tenantID/sessionID only.
// Foreign tenants cannot cancel another tenant's sessions.
func (s *Scheduler) CancelSession(tenantID, sessionID string) (int, error) {
	if err := validateID(tenantID); err != nil {
		return 0, err
	}
	if err := validateID(sessionID); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.tenants[tenantID]
	if !ok {
		return 0, ErrTenantNotFound
	}
	sq, ok := ts.sessions[sessionID]
	if !ok {
		return 0, ErrSessionNotFound
	}
	removed := len(sq.tasks)
	for _, t := range sq.tasks {
		delete(s.activeIDs, t.ID)
	}
	delete(ts.sessions, sessionID)
	removeString(&ts.sessionRing, sessionID)
	if len(ts.sessionRing) == 0 {
		ts.sessCursor = 0
	} else {
		ts.sessCursor %= len(ts.sessionRing)
	}
	ts.queued -= removed
	if ts.queued == 0 {
		ts.deficit = 0
	}
	s.totalQueued -= removed
	return removed, nil
}

// Stats returns tenant-scoped DRR counters for tenantID.
func (s *Scheduler) Stats(tenantID string) (TenantStats, error) {
	if err := validateID(tenantID); err != nil {
		return TenantStats{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.tenants[tenantID]
	if !ok {
		return TenantStats{}, ErrTenantNotFound
	}
	return TenantStats{
		TenantID:       ts.tenantID,
		Weight:         ts.weight,
		Queued:         ts.queued,
		ActiveSessions: len(ts.sessions),
		Deficit:        ts.deficit,
		ServedTasks:    ts.servedTasks,
		ServedCost:     ts.servedCost,
	}, nil
}

// GlobalStats returns aggregate counters without exposing tenant identifiers.
func (s *Scheduler) GlobalStats() GlobalStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return GlobalStats{
		TotalQueued: s.totalQueued,
		TenantCount: len(s.tenants),
		ServedTasks: s.servedTasks,
		ServedCost:  s.servedCost,
	}
}

// CheckpointEnvelope describes a stage-replacement session migration checkpoint.
type CheckpointEnvelope struct {
	EnvelopeID    string
	TenantID      string
	SessionID     string
	PlanID        string
	StageIndex    int
	SourcePeerID  string
	TargetPeerID  string
	Epoch         uint64
	Sequence      uint64
	LayerStart    int
	LayerEnd      int
	KVBytes       int64
	Payload       []byte
	PayloadSHA256 string
	CreatedAtMS   int64
	ExpiresAtMS   int64
}

// MigrationContext supplies the receiver's authoritative tenant/session fence.
type MigrationContext struct {
	ExpectedTenantID   string
	ExpectedSessionID  string
	ExpectedPlanID     string
	ExpectedStageIndex int
	ExpectedLayerStart int
	ExpectedLayerEnd   int
	MinEpoch           uint64
	LastSequence       uint64
	NowMS              int64
	RevokedPeers       []string
}

// MigrationLimits bounds checkpoint validation sizes and lifetime (CWE-400).
type MigrationLimits struct {
	MaxStages          int
	MaxLayers          int
	MaxCheckpointBytes int64
	MaxTTLMS           int64
	MaxRevokedPeers    int
	RequirePayload     bool
}

// DefaultMigrationLimits returns safe defaults for migration validation.
func DefaultMigrationLimits() MigrationLimits {
	return MigrationLimits{
		MaxStages:          MaxStagesLimit,
		MaxLayers:          MaxLayersLimit,
		MaxCheckpointBytes: MaxCheckpointBytesLimit,
		MaxTTLMS:           MaxTTLMSLimit,
		MaxRevokedPeers:    MaxRevokedPeersLimit,
		RequirePayload:     false,
	}
}

// SealPayload computes the lowercase SHA-256 hex digest and byte length of payload.
func SealPayload(payload []byte) (string, int64) {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), int64(len(payload))
}

// ValidateMigrationEnvelope verifies tenant isolation, epoch/sequence fencing,
// peer revocation, TTL, bounds, and constant-time SHA-256 payload integrity.
func ValidateMigrationEnvelope(env CheckpointEnvelope, ctx MigrationContext, limits MigrationLimits) error {
	if limits.MaxStages <= 0 || limits.MaxStages > MaxStagesLimit ||
		limits.MaxLayers <= 0 || limits.MaxLayers > MaxLayersLimit ||
		limits.MaxCheckpointBytes <= 0 || limits.MaxCheckpointBytes > MaxCheckpointBytesLimit ||
		limits.MaxTTLMS <= 0 || limits.MaxTTLMS > MaxTTLMSLimit ||
		limits.MaxRevokedPeers <= 0 || limits.MaxRevokedPeers > MaxRevokedPeersLimit {
		return ErrInvalidConfig
	}
	for _, id := range []string{env.EnvelopeID, env.TenantID, env.SessionID, env.PlanID, env.SourcePeerID, env.TargetPeerID, ctx.ExpectedTenantID, ctx.ExpectedSessionID, ctx.ExpectedPlanID} {
		if err := validateID(id); err != nil {
			return err
		}
	}
	if len(ctx.RevokedPeers) > limits.MaxRevokedPeers {
		return ErrInvalidConfig
	}
	if env.TenantID != ctx.ExpectedTenantID {
		return ErrTenantMismatch
	}
	if env.SessionID != ctx.ExpectedSessionID {
		return ErrSessionMismatch
	}
	if env.PlanID != ctx.ExpectedPlanID {
		return ErrPlanMismatch
	}
	if env.StageIndex < 0 || env.StageIndex >= limits.MaxStages || env.StageIndex != ctx.ExpectedStageIndex {
		return ErrStageMismatch
	}
	if env.LayerStart < 0 || env.LayerEnd <= env.LayerStart || env.LayerEnd > limits.MaxLayers ||
		env.LayerStart != ctx.ExpectedLayerStart || env.LayerEnd != ctx.ExpectedLayerEnd {
		return ErrLayerRangeMismatch
	}
	if env.SourcePeerID == env.TargetPeerID {
		return ErrPeerConflict
	}
	for _, revoked := range ctx.RevokedPeers {
		if err := validateID(revoked); err != nil {
			return err
		}
		if revoked == env.SourcePeerID || revoked == env.TargetPeerID {
			return ErrPeerRevoked
		}
	}
	if env.Epoch == 0 || env.Epoch <= ctx.MinEpoch {
		return ErrStaleEpoch
	}
	if env.Sequence == 0 || env.Sequence <= ctx.LastSequence {
		return ErrStaleSequence
	}
	if env.CreatedAtMS < 0 || env.ExpiresAtMS <= env.CreatedAtMS || env.ExpiresAtMS-env.CreatedAtMS > limits.MaxTTLMS {
		return ErrInvalidTTL
	}
	if ctx.NowMS < env.CreatedAtMS || ctx.NowMS >= env.ExpiresAtMS {
		return ErrEnvelopeExpired
	}
	if env.KVBytes < 0 || env.KVBytes > limits.MaxCheckpointBytes {
		return ErrPayloadTooLarge
	}
	if err := validateSHA256Hex(env.PayloadSHA256); err != nil {
		return err
	}
	if limits.RequirePayload && len(env.Payload) == 0 && env.KVBytes > 0 {
		return ErrChecksumMismatch
	}
	if len(env.Payload) > 0 || limits.RequirePayload {
		if int64(len(env.Payload)) != env.KVBytes {
			return ErrChecksumMismatch
		}
		sum := sha256.Sum256(env.Payload)
		gotHex := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(env.PayloadSHA256)) != 1 {
			return ErrChecksumMismatch
		}
	}
	return nil
}

// ComputeEnvelopeDigest returns a domain-separated SHA-256 over envelope metadata.
func ComputeEnvelopeDigest(env CheckpointEnvelope) (string, error) {
	for _, id := range []string{env.EnvelopeID, env.TenantID, env.SessionID, env.PlanID, env.SourcePeerID, env.TargetPeerID} {
		if err := validateID(id); err != nil {
			return "", err
		}
	}
	if err := validateSHA256Hex(env.PayloadSHA256); err != nil {
		return "", err
	}
	h := sha256.New()
	writeLP(h, ckptDigestDomain)
	writeLP(h, env.EnvelopeID)
	writeLP(h, env.TenantID)
	writeLP(h, env.SessionID)
	writeLP(h, env.PlanID)
	writeI64(h, int64(env.StageIndex))
	writeLP(h, env.SourcePeerID)
	writeLP(h, env.TargetPeerID)
	writeU64(h, env.Epoch)
	writeU64(h, env.Sequence)
	writeI64(h, int64(env.LayerStart))
	writeI64(h, int64(env.LayerEnd))
	writeI64(h, env.KVBytes)
	writeLP(h, env.PayloadSHA256)
	writeI64(h, env.CreatedAtMS)
	writeI64(h, env.ExpiresAtMS)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func removeString(slice *[]string, target string) {
	s := *slice
	for i, v := range s {
		if v == target {
			copy(s[i:], s[i+1:])
			*slice = s[:len(s)-1]
			return
		}
	}
}

func validateID(s string) error {
	if len(s) == 0 || len(s) > MaxIDLen || strings.TrimSpace(s) != s {
		return ErrInvalidID
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return ErrInvalidID
		}
	}
	return nil
}

func validateSHA256Hex(s string) error {
	if len(s) != 64 {
		return ErrInvalidDigest
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidDigest
		}
	}
	return nil
}

func writeLP(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeI64(h interface{ Write([]byte) (int, error) }, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = h.Write(buf[:])
}

func writeU64(h interface{ Write([]byte) (int, error) }, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = h.Write(buf[:])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
