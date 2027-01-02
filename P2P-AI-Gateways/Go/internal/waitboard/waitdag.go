// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waitboard/waitdag.go
// Purpose: WAIT-03..06 non-interrupting multi-timer DAG scheduler and portable
//          nexus.wait_state.v1 JSON snapshot interop with nexus-engine
//          (crates/nexus-runtime/src/wait_dag_scheduler.rs).
//
// Capability contract:
//   - needs: none (Go standard library only; reuses ErrInvalidInput)
//   - fails: ErrInvalidInput, ErrDAGLimitExceeded, ErrInvalidEnvelope
//   - provide: BranchState, WaitBranch, WaitDAGDecision, WaitTimerSpec,
//              WaitStateEnvelopeV1, SelectNextSiblingBranch, WaitDAGSession,
//              NewWaitDAGSession, ValidateWaitStateEnvelope,
//              MarshalWaitStateEnvelope, UnmarshalWaitStateEnvelope
//
// Security:
//   - CWE-20: strict ASCII ID validation, branch state allow-list, and
//     DisallowUnknownFields + trailing-token checks on JSON interop envelopes.
//   - CWE-400: hard caps of 32 concurrent timers per session, <= 900 s per timer,
//     128 branches, 128 subtasks, 64 station WIP, and 64 KiB JSON envelopes.
//   - CCR-1: ready sibling branches marked interrupts_foreground are skipped so
//     background wait activity never interrupts the foreground window.
// =============================================================================

package waitboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
)

const (
	// WaitStateSchemaV1 matches nexus-engine WAIT_STATE_SCHEMA_V1 for interop.
	WaitStateSchemaV1 = "nexus.wait_state.v1"
	// MaxDAGTimerSecs is the hard 15-minute ceiling per timer (WAIT-03..06).
	MaxDAGTimerSecs uint64 = 900
	// MaxDAGTimersPerSession caps concurrent timers per DAG session (WAIT-03..06).
	MaxDAGTimersPerSession = 32
	// MaxDAGBranches caps sibling branches evaluated in one selection pass (CWE-400).
	MaxDAGBranches = 128
	// MaxDAGSubtasks caps ready subtask IDs carried in a snapshot envelope (CWE-400).
	MaxDAGSubtasks = 128
	// MaxDAGStationWIP matches nexus-engine MAX_STATION_WIP (CWE-400).
	MaxDAGStationWIP = 64
	// MaxDAGWakeOnIDs caps wake_on subscriptions per WaitTimerSpec (CWE-400).
	MaxDAGWakeOnIDs = 8
	// MaxDAGEnvelopeBytes caps serialized nexus.wait_state.v1 JSON payload size (CWE-400).
	MaxDAGEnvelopeBytes = 64 * 1024
)

var (
	// ErrDAGLimitExceeded is returned when session timer, branch, or payload caps are hit.
	ErrDAGLimitExceeded = errors.New("waitboard: wait dag limit exceeded")
	// ErrInvalidEnvelope is returned when a nexus.wait_state.v1 envelope fails validation.
	ErrInvalidEnvelope = errors.New("waitboard: invalid nexus.wait_state.v1 envelope")
)

// BranchState matches nexus-engine BranchState (snake_case wire values).
type BranchState string

const (
	BranchWaiting BranchState = "waiting"
	BranchReady   BranchState = "ready"
	BranchRunning BranchState = "running"
	BranchBlocked BranchState = "blocked"
	BranchDone    BranchState = "done"
)

// WaitBranch represents a sibling branch in the WaitBoard DAG.
type WaitBranch struct {
	BranchID             string      `json:"branch_id"`
	State                BranchState `json:"state"`
	Priority             uint32      `json:"priority"`
	TimerRemainingSecs   uint64      `json:"timer_remaining_secs"`
	InterruptsForeground bool        `json:"interrupts_foreground"`
}

// WaitDAGDecision reports the selected non-interrupting sibling branch while timers tick.
type WaitDAGDecision struct {
	SelectedBranchID            *string `json:"selected_branch_id"`
	TickingWaitingBranches      int     `json:"ticking_waiting_branches"`
	SkippedInterruptingBranches int     `json:"skipped_interrupting_branches"`
}

// WaitTimerSpec matches nexus-engine WaitTimerSpec for nexus.wait_state.v1 interop.
type WaitTimerSpec struct {
	TimerID       string   `json:"timer_id"`
	DurationSecs  uint64   `json:"duration_secs"`
	RemainingSecs uint64   `json:"remaining_secs"`
	WakeOn        []string `json:"wake_on"`
	Active        bool     `json:"active"`
}

// WaitStateEnvelopeV1 is the portable nexus.wait_state.v1 snapshot envelope (WAIT-06).
type WaitStateEnvelopeV1 struct {
	Schema            string          `json:"schema"`
	SessionID         string          `json:"session_id"`
	ExportedAtMs      uint64          `json:"exported_at_ms"`
	MaxTimerSecs      uint64          `json:"max_timer_secs"`
	MaxParallelTimers int             `json:"max_parallel_timers"`
	ActiveTimers      []WaitTimerSpec `json:"active_timers"`
	ReadySubtaskIDs   []string        `json:"ready_subtask_ids"`
	StationWIPBound   int             `json:"station_wip_bound"`
}

// validDAGID matches nexus-engine is_valid_wait_id: 1..=128 ASCII [a-zA-Z0-9._-].
func validDAGID(id string) bool {
	if id == "" || len(id) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func validBranchState(s BranchState) bool {
	switch s {
	case BranchWaiting, BranchReady, BranchRunning, BranchBlocked, BranchDone:
		return true
	default:
		return false
	}
}

func validateTimerSpec(t WaitTimerSpec) error {
	if !validDAGID(t.TimerID) {
		return fmt.Errorf("%w: invalid timer_id %q", ErrInvalidInput, t.TimerID)
	}
	if t.DurationSecs == 0 || t.DurationSecs > MaxDAGTimerSecs {
		return fmt.Errorf("%w: timer %q duration_secs %d must be in 1..%d", ErrInvalidInput, t.TimerID, t.DurationSecs, MaxDAGTimerSecs)
	}
	if t.RemainingSecs > MaxDAGTimerSecs || t.RemainingSecs > t.DurationSecs {
		return fmt.Errorf("%w: timer %q remaining_secs %d exceeds duration or %d s cap", ErrInvalidInput, t.TimerID, t.RemainingSecs, MaxDAGTimerSecs)
	}
	if len(t.WakeOn) > MaxDAGWakeOnIDs {
		return fmt.Errorf("%w: timer %q wake_on exceeds %d cap", ErrDAGLimitExceeded, t.TimerID, MaxDAGWakeOnIDs)
	}
	seen := make(map[string]struct{}, len(t.WakeOn))
	for _, ev := range t.WakeOn {
		if !validDAGID(ev) {
			return fmt.Errorf("%w: invalid wake_on event id %q", ErrInvalidInput, ev)
		}
		if _, dup := seen[ev]; dup {
			return fmt.Errorf("%w: duplicate wake_on event id %q", ErrInvalidInput, ev)
		}
		seen[ev] = struct{}{}
	}
	return nil
}

func cloneTimerSpec(t WaitTimerSpec) WaitTimerSpec {
	cp := t
	if len(t.WakeOn) == 0 {
		cp.WakeOn = []string{}
	} else {
		cp.WakeOn = append([]string(nil), t.WakeOn...)
		sort.Strings(cp.WakeOn)
	}
	return cp
}

// SelectNextSiblingBranch selects the highest-priority Ready sibling branch that
// does not interrupt the foreground (CCR-1), while enforcing the <= 900 s timer cap.
func SelectNextSiblingBranch(branches []WaitBranch) (WaitDAGDecision, error) {
	if len(branches) > MaxDAGBranches {
		return WaitDAGDecision{}, fmt.Errorf("%w: branch count %d exceeds %d cap", ErrDAGLimitExceeded, len(branches), MaxDAGBranches)
	}

	seen := make(map[string]struct{}, len(branches))
	ticking := 0
	skipped := 0
	bestIdx := -1

	for i, b := range branches {
		if !validDAGID(b.BranchID) {
			return WaitDAGDecision{}, fmt.Errorf("%w: invalid branch_id %q", ErrInvalidInput, b.BranchID)
		}
		if _, dup := seen[b.BranchID]; dup {
			return WaitDAGDecision{}, fmt.Errorf("%w: duplicate branch_id %q", ErrInvalidInput, b.BranchID)
		}
		seen[b.BranchID] = struct{}{}
		if !validBranchState(b.State) {
			return WaitDAGDecision{}, fmt.Errorf("%w: invalid branch state %q", ErrInvalidInput, b.State)
		}
		if b.TimerRemainingSecs > MaxDAGTimerSecs {
			return WaitDAGDecision{}, fmt.Errorf("%w: branch %q timer_remaining_secs %d exceeds %d s cap", ErrInvalidInput, b.BranchID, b.TimerRemainingSecs, MaxDAGTimerSecs)
		}
		if b.State == BranchWaiting && b.TimerRemainingSecs > 0 {
			ticking++
		}
		if b.State != BranchReady {
			continue
		}
		if b.InterruptsForeground {
			skipped++
			continue
		}
		if bestIdx == -1 ||
			b.Priority > branches[bestIdx].Priority ||
			(b.Priority == branches[bestIdx].Priority && b.BranchID < branches[bestIdx].BranchID) {
			bestIdx = i
		}
	}

	var selected *string
	if bestIdx >= 0 {
		id := branches[bestIdx].BranchID
		selected = &id
	}
	return WaitDAGDecision{
		SelectedBranchID:            selected,
		TickingWaitingBranches:      ticking,
		SkippedInterruptingBranches: skipped,
	}, nil
}

// ValidateWaitStateEnvelope verifies a portable nexus.wait_state.v1 snapshot envelope.
func ValidateWaitStateEnvelope(env WaitStateEnvelopeV1) error {
	if env.Schema != WaitStateSchemaV1 {
		return fmt.Errorf("%w: schema must be %q", ErrInvalidEnvelope, WaitStateSchemaV1)
	}
	if !validDAGID(env.SessionID) {
		return fmt.Errorf("%w: invalid session_id", ErrInvalidEnvelope)
	}
	if env.MaxTimerSecs != MaxDAGTimerSecs {
		return fmt.Errorf("%w: max_timer_secs must be %d", ErrInvalidEnvelope, MaxDAGTimerSecs)
	}
	if env.MaxParallelTimers != MaxDAGTimersPerSession {
		return fmt.Errorf("%w: max_parallel_timers must be %d", ErrInvalidEnvelope, MaxDAGTimersPerSession)
	}
	if len(env.ActiveTimers) > MaxDAGTimersPerSession {
		return fmt.Errorf("%w: active_timers %d exceeds %d cap", ErrInvalidEnvelope, len(env.ActiveTimers), MaxDAGTimersPerSession)
	}
	if env.StationWIPBound < 1 || env.StationWIPBound > MaxDAGStationWIP {
		return fmt.Errorf("%w: station_wip_bound must be in 1..%d", ErrInvalidEnvelope, MaxDAGStationWIP)
	}
	seenTimers := make(map[string]struct{}, len(env.ActiveTimers))
	for _, t := range env.ActiveTimers {
		if err := validateTimerSpec(t); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
		}
		if !t.Active {
			return fmt.Errorf("%w: timer %q in active_timers must have active=true", ErrInvalidEnvelope, t.TimerID)
		}
		if _, dup := seenTimers[t.TimerID]; dup {
			return fmt.Errorf("%w: duplicate timer_id %q", ErrInvalidEnvelope, t.TimerID)
		}
		seenTimers[t.TimerID] = struct{}{}
	}
	if len(env.ReadySubtaskIDs) > MaxDAGSubtasks {
		return fmt.Errorf("%w: ready_subtask_ids %d exceeds %d cap", ErrInvalidEnvelope, len(env.ReadySubtaskIDs), MaxDAGSubtasks)
	}
	seenSubtasks := make(map[string]struct{}, len(env.ReadySubtaskIDs))
	for _, sid := range env.ReadySubtaskIDs {
		if !validDAGID(sid) {
			return fmt.Errorf("%w: invalid ready subtask id %q", ErrInvalidEnvelope, sid)
		}
		if _, dup := seenSubtasks[sid]; dup {
			return fmt.Errorf("%w: duplicate ready subtask id %q", ErrInvalidEnvelope, sid)
		}
		seenSubtasks[sid] = struct{}{}
	}
	return nil
}

// MarshalWaitStateEnvelope validates and encodes a nexus.wait_state.v1 envelope to JSON.
// Empty slices are normalized to [] rather than null for strict Rust serde compatibility.
func MarshalWaitStateEnvelope(env WaitStateEnvelopeV1) ([]byte, error) {
	if err := ValidateWaitStateEnvelope(env); err != nil {
		return nil, err
	}
	cp := env
	if len(env.ActiveTimers) == 0 {
		cp.ActiveTimers = []WaitTimerSpec{}
	} else {
		cp.ActiveTimers = make([]WaitTimerSpec, len(env.ActiveTimers))
		for i, t := range env.ActiveTimers {
			cp.ActiveTimers[i] = cloneTimerSpec(t)
		}
	}
	if len(env.ReadySubtaskIDs) == 0 {
		cp.ReadySubtaskIDs = []string{}
	} else {
		cp.ReadySubtaskIDs = append([]string(nil), env.ReadySubtaskIDs...)
	}
	data, err := json.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %v", ErrInvalidEnvelope, err)
	}
	if len(data) > MaxDAGEnvelopeBytes {
		return nil, fmt.Errorf("%w: encoded envelope %d bytes exceeds %d cap", ErrDAGLimitExceeded, len(data), MaxDAGEnvelopeBytes)
	}
	return data, nil
}

// UnmarshalWaitStateEnvelope strictly decodes and validates a nexus.wait_state.v1 JSON payload.
func UnmarshalWaitStateEnvelope(raw []byte) (WaitStateEnvelopeV1, error) {
	if len(raw) == 0 {
		return WaitStateEnvelopeV1{}, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if len(raw) > MaxDAGEnvelopeBytes {
		return WaitStateEnvelopeV1{}, fmt.Errorf("%w: payload %d bytes exceeds %d cap", ErrDAGLimitExceeded, len(raw), MaxDAGEnvelopeBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env WaitStateEnvelopeV1
	if err := dec.Decode(&env); err != nil {
		return WaitStateEnvelopeV1{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return WaitStateEnvelopeV1{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidEnvelope)
	}
	if env.ActiveTimers == nil {
		env.ActiveTimers = []WaitTimerSpec{}
	}
	if env.ReadySubtaskIDs == nil {
		env.ReadySubtaskIDs = []string{}
	}
	for i := range env.ActiveTimers {
		if env.ActiveTimers[i].WakeOn == nil {
			env.ActiveTimers[i].WakeOn = []string{}
		}
	}
	if err := ValidateWaitStateEnvelope(env); err != nil {
		return WaitStateEnvelopeV1{}, err
	}
	return env, nil
}

// WaitDAGSession holds up to 32 concurrent bounded timers (<= 900 s each) for
// one session and exports portable nexus.wait_state.v1 snapshots.
type WaitDAGSession struct {
	mu              sync.Mutex
	sessionID       string
	stationWIPBound int
	timers          map[string]WaitTimerSpec
}

// NewWaitDAGSession creates a bounded WAIT-03..06 session.
func NewWaitDAGSession(sessionID string, stationWIPBound int) (*WaitDAGSession, error) {
	if !validDAGID(sessionID) {
		return nil, fmt.Errorf("%w: invalid session_id", ErrInvalidInput)
	}
	if stationWIPBound < 1 || stationWIPBound > MaxDAGStationWIP {
		return nil, fmt.Errorf("%w: station_wip_bound must be in 1..%d", ErrInvalidInput, MaxDAGStationWIP)
	}
	return &WaitDAGSession{
		sessionID:       sessionID,
		stationWIPBound: stationWIPBound,
		timers:          make(map[string]WaitTimerSpec),
	}, nil
}

// RegisterTimer adds an active timer (up to MaxDAGTimersPerSession = 32, <= 900 s).
func (s *WaitDAGSession) RegisterTimer(spec WaitTimerSpec) error {
	if err := validateTimerSpec(spec); err != nil {
		return err
	}
	if !spec.Active {
		return fmt.Errorf("%w: registered timer %q must be active", ErrInvalidInput, spec.TimerID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.timers[spec.TimerID]; exists {
		return fmt.Errorf("%w: duplicate timer_id %q", ErrInvalidInput, spec.TimerID)
	}
	activeCount := 0
	for _, t := range s.timers {
		if t.Active {
			activeCount++
		}
	}
	if activeCount >= MaxDAGTimersPerSession {
		return fmt.Errorf("%w: max %d concurrent timers per session", ErrDAGLimitExceeded, MaxDAGTimersPerSession)
	}
	s.timers[spec.TimerID] = cloneTimerSpec(spec)
	return nil
}

// ResolveTimer marks a timer inactive (resolved or cancelled) and returns whether it existed.
func (s *WaitDAGSession) ResolveTimer(timerID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.timers[timerID]
	if !ok {
		return false
	}
	t.Active = false
	t.RemainingSecs = 0
	s.timers[timerID] = t
	return true
}

// ActiveCount reports the number of currently active timers in the session.
func (s *WaitDAGSession) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.timers {
		if t.Active {
			n++
		}
	}
	return n
}

// ExportEnvelope builds a sorted, validated nexus.wait_state.v1 snapshot envelope.
func (s *WaitDAGSession) ExportEnvelope(exportedAtMs uint64, readySubtaskIDs []string) (WaitStateEnvelopeV1, error) {
	if len(readySubtaskIDs) > MaxDAGSubtasks {
		return WaitStateEnvelopeV1{}, fmt.Errorf("%w: ready_subtask_ids exceeds %d cap", ErrDAGLimitExceeded, MaxDAGSubtasks)
	}
	s.mu.Lock()
	active := make([]WaitTimerSpec, 0, len(s.timers))
	for _, t := range s.timers {
		if t.Active {
			active = append(active, cloneTimerSpec(t))
		}
	}
	sessionID := s.sessionID
	wip := s.stationWIPBound
	s.mu.Unlock()

	sort.Slice(active, func(i, j int) bool { return active[i].TimerID < active[j].TimerID })
	ready := []string{}
	if len(readySubtaskIDs) > 0 {
		ready = append([]string(nil), readySubtaskIDs...)
	}
	env := WaitStateEnvelopeV1{
		Schema:            WaitStateSchemaV1,
		SessionID:         sessionID,
		ExportedAtMs:      exportedAtMs,
		MaxTimerSecs:      MaxDAGTimerSecs,
		MaxParallelTimers: MaxDAGTimersPerSession,
		ActiveTimers:      active,
		ReadySubtaskIDs:   ready,
		StationWIPBound:   wip,
	}
	if err := ValidateWaitStateEnvelope(env); err != nil {
		return WaitStateEnvelopeV1{}, err
	}
	return env, nil
}
