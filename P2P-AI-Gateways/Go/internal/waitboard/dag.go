// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waitboard/dag.go
// Purpose: WAIT-06..08 non-interrupting parallel WaitDAG scheduler implementing
//          the canonical nexus.wait_state.v1 task/timer graph contract shared
//          across Rust (nexus-engine, nexus-p2p-ide), Go (nexus-p2p-network),
//          TS/JS (nexus-router, kairos-ide), and Python (tandemforge).
//
// Capability contract:
//   - needs: none (Go standard library only; reuses waitdag.go constants & validators)
//   - fails: ErrInvalidInput, ErrDAGLimitExceeded, ErrInvalidEnvelope,
//            ErrDurationMustBePositive, ErrDurationExceedsMax900s,
//            ErrParallelTimerLimitExceeded32, ErrSubtaskLimitExceeded128,
//            ErrWaitDAGCycle, ErrUnknownDAGReference
//   - provide: SubtaskKind, SubtaskKindDAGRoute, SubtaskKindP2PMapMerge,
//              DAGSubtask, WaitDAGSnapshot, WaitDAGScheduleResult, WakeResult,
//              WaitDAG, NewWaitDAG, ValidateDAGTimerSpec, ValidateWaitDAGSnapshot,
//              MarshalWaitDAGSnapshot, UnmarshalWaitDAGSnapshot,
//              ImportWaitDAGSnapshot
//
// Security:
//   - CWE-20: strict ASCII ID allow-list, subtask kind allow-list, cycle checks,
//     reference integrity, and DisallowUnknownFields + trailing-token checks on
//     nexus.wait_state.v1 JSON payloads.
//   - CWE-400: hard caps of 1..=900 s per timer, <= 32 parallel active timers per
//     session, <= 128 total stored timer records, <= 128 subtasks, <= 16
//     dependencies/blockers per subtask, and 64 KiB JSON snapshot ceiling.
//   - CCR-1 / CCR-5: zero busy-spin polling; ready subtasks marked
//     interrupts_foreground are skipped so background waits never disturb the
//     foreground window.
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
	// MaxDAGStoredTimers caps retained timer records (active + resolved) per WaitDAG (CWE-400).
	MaxDAGStoredTimers = 128
	// MaxDAGDepsPerSubtask caps depends_on and blocked_by_timers list lengths (CWE-400).
	MaxDAGDepsPerSubtask = 16
)

var (
	// ErrDurationMustBePositive reports a timer with duration_secs == 0.
	ErrDurationMustBePositive = errors.New("duration_must_be_positive")
	// ErrDurationExceedsMax900s reports a timer exceeding the 900 s (15 min) cap.
	ErrDurationExceedsMax900s = errors.New("duration_exceeds_max_900s")
	// ErrParallelTimerLimitExceeded32 reports > 32 active parallel timers in a session.
	ErrParallelTimerLimitExceeded32 = errors.New("parallel_timer_limit_exceeded_32")
	// ErrSubtaskLimitExceeded128 reports > 128 subtasks in a WaitDAG session.
	ErrSubtaskLimitExceeded128 = errors.New("subtask_limit_exceeded_128")
	// ErrWaitDAGCycle reports a dependency cycle across subtask depends_on edges.
	ErrWaitDAGCycle = errors.New("wait_dag_cycle_detected")
	// ErrUnknownDAGReference reports a subtask referencing an unknown subtask or timer ID.
	ErrUnknownDAGReference = errors.New("wait_dag_unknown_reference")
)

// SubtaskKind identifies the allowed non-interrupting background subtask classes.
type SubtaskKind string

const (
	// SubtaskKindDAGRoute represents a ready local/remote DAG routing subtask.
	SubtaskKindDAGRoute SubtaskKind = "dag_route"
	// SubtaskKindP2PMapMerge represents a P2P map-reduce merge subtask.
	SubtaskKindP2PMapMerge SubtaskKind = "p2p_map_merge"
)

// DAGSubtask models one subtask node inside a nexus.wait_state.v1 WaitDAG.
type DAGSubtask struct {
	SubtaskID            string      `json:"subtask_id"`
	Kind                 SubtaskKind `json:"kind"`
	DependsOn            []string    `json:"depends_on"`
	BlockedByTimers      []string    `json:"blocked_by_timers"`
	Priority             uint32      `json:"priority"`
	InterruptsForeground bool        `json:"interrupts_foreground"`
	Completed            bool        `json:"completed"`
}

// WaitDAGSnapshot is the portable nexus.wait_state.v1 JSON representation of a
// full WaitDAG (timers + subtasks with dependency/blocker edges).
type WaitDAGSnapshot struct {
	Schema    string          `json:"schema"`
	SessionID string          `json:"session_id"`
	Timers    []WaitTimerSpec `json:"timers"`
	Subtasks  []DAGSubtask    `json:"subtasks"`
}

// WaitDAGScheduleResult summarizes one non-interrupting scheduling pass.
type WaitDAGScheduleResult struct {
	SelectedSubtaskID   *string  `json:"selected_subtask_id"`
	ActiveTimerCount    int      `json:"active_timer_count"`
	SkippedInterrupting int      `json:"skipped_interrupting"`
	ReadySubtaskIDs     []string `json:"ready_subtask_ids"`
}

// WakeResult reports which timers woke early and which subtasks became unblocked.
type WakeResult struct {
	EventID             string   `json:"event_id"`
	WokenTimerIDs       []string `json:"woken_timer_ids"`
	UnblockedSubtaskIDs []string `json:"unblocked_subtask_ids"`
}

func validSubtaskKind(k SubtaskKind) bool {
	return k == SubtaskKindDAGRoute || k == SubtaskKindP2PMapMerge
}

// ValidateDAGTimerSpec validates one WaitTimerSpec against the canonical
// 1..=900 s bounds, returning wrapped cross-language sentinel errors.
func ValidateDAGTimerSpec(t WaitTimerSpec) error {
	if !validDAGID(t.TimerID) {
		return fmt.Errorf("%w: invalid timer_id %q", ErrInvalidInput, t.TimerID)
	}
	if t.DurationSecs == 0 {
		return fmt.Errorf("%w: %w: timer %q", ErrInvalidInput, ErrDurationMustBePositive, t.TimerID)
	}
	if t.DurationSecs > MaxDAGTimerSecs {
		return fmt.Errorf("%w: %w: timer %q duration_secs %d", ErrInvalidInput, ErrDurationExceedsMax900s, t.TimerID, t.DurationSecs)
	}
	if t.RemainingSecs > MaxDAGTimerSecs {
		return fmt.Errorf("%w: %w: timer %q remaining_secs %d", ErrInvalidInput, ErrDurationExceedsMax900s, t.TimerID, t.RemainingSecs)
	}
	if t.RemainingSecs > t.DurationSecs {
		return fmt.Errorf("%w: timer %q remaining_secs %d exceeds duration_secs %d", ErrInvalidInput, t.TimerID, t.RemainingSecs, t.DurationSecs)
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

func validateDAGSubtaskFields(s DAGSubtask) error {
	if !validDAGID(s.SubtaskID) {
		return fmt.Errorf("%w: invalid subtask_id %q", ErrInvalidInput, s.SubtaskID)
	}
	if !validSubtaskKind(s.Kind) {
		return fmt.Errorf("%w: unsupported subtask kind %q", ErrInvalidInput, s.Kind)
	}
	if len(s.DependsOn) > MaxDAGDepsPerSubtask {
		return fmt.Errorf("%w: subtask %q depends_on exceeds %d cap", ErrDAGLimitExceeded, s.SubtaskID, MaxDAGDepsPerSubtask)
	}
	if len(s.BlockedByTimers) > MaxDAGDepsPerSubtask {
		return fmt.Errorf("%w: subtask %q blocked_by_timers exceeds %d cap", ErrDAGLimitExceeded, s.SubtaskID, MaxDAGDepsPerSubtask)
	}
	seenDeps := make(map[string]struct{}, len(s.DependsOn))
	for _, dep := range s.DependsOn {
		if !validDAGID(dep) {
			return fmt.Errorf("%w: subtask %q invalid depends_on id %q", ErrInvalidInput, s.SubtaskID, dep)
		}
		if dep == s.SubtaskID {
			return fmt.Errorf("%w: %w: subtask %q depends on itself", ErrInvalidInput, ErrWaitDAGCycle, s.SubtaskID)
		}
		if _, dup := seenDeps[dep]; dup {
			return fmt.Errorf("%w: subtask %q duplicate depends_on %q", ErrInvalidInput, s.SubtaskID, dep)
		}
		seenDeps[dep] = struct{}{}
	}
	seenTimers := make(map[string]struct{}, len(s.BlockedByTimers))
	for _, tid := range s.BlockedByTimers {
		if !validDAGID(tid) {
			return fmt.Errorf("%w: subtask %q invalid blocked_by_timers id %q", ErrInvalidInput, s.SubtaskID, tid)
		}
		if _, dup := seenTimers[tid]; dup {
			return fmt.Errorf("%w: subtask %q duplicate blocked_by_timers %q", ErrInvalidInput, s.SubtaskID, tid)
		}
		seenTimers[tid] = struct{}{}
	}
	return nil
}

func cloneDAGSubtask(s DAGSubtask) DAGSubtask {
	cp := s
	if len(s.DependsOn) == 0 {
		cp.DependsOn = []string{}
	} else {
		cp.DependsOn = append([]string(nil), s.DependsOn...)
		sort.Strings(cp.DependsOn)
	}
	if len(s.BlockedByTimers) == 0 {
		cp.BlockedByTimers = []string{}
	} else {
		cp.BlockedByTimers = append([]string(nil), s.BlockedByTimers...)
		sort.Strings(cp.BlockedByTimers)
	}
	return cp
}

// ValidateWaitDAGSnapshot checks schema, bounds, unique IDs, reference integrity,
// and acyclicity on a WaitDAGSnapshot.
func ValidateWaitDAGSnapshot(snap WaitDAGSnapshot) error {
	if snap.Schema != WaitStateSchemaV1 {
		return fmt.Errorf("%w: schema must be %q", ErrInvalidEnvelope, WaitStateSchemaV1)
	}
	if !validDAGID(snap.SessionID) {
		return fmt.Errorf("%w: invalid session_id", ErrInvalidEnvelope)
	}
	if len(snap.Timers) > MaxDAGStoredTimers {
		return fmt.Errorf("%w: %w: timers count %d exceeds %d cap", ErrInvalidEnvelope, ErrDAGLimitExceeded, len(snap.Timers), MaxDAGStoredTimers)
	}
	if len(snap.Subtasks) > MaxDAGSubtasks {
		return fmt.Errorf("%w: %w: subtasks count %d", ErrInvalidEnvelope, ErrSubtaskLimitExceeded128, len(snap.Subtasks))
	}

	timersByID := make(map[string]WaitTimerSpec, len(snap.Timers))
	activeCount := 0
	for _, t := range snap.Timers {
		if err := ValidateDAGTimerSpec(t); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
		}
		if _, dup := timersByID[t.TimerID]; dup {
			return fmt.Errorf("%w: duplicate timer_id %q", ErrInvalidEnvelope, t.TimerID)
		}
		timersByID[t.TimerID] = t
		if t.Active {
			activeCount++
		}
	}
	// SECURITY: hard cap of 32 concurrent active timers prevents fan-out exhaustion (CWE-400).
	if activeCount > MaxDAGTimersPerSession {
		return fmt.Errorf("%w: %w: active count %d", ErrDAGLimitExceeded, ErrParallelTimerLimitExceeded32, activeCount)
	}

	subtasksByID := make(map[string]DAGSubtask, len(snap.Subtasks))
	for _, s := range snap.Subtasks {
		if err := validateDAGSubtaskFields(s); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
		}
		if _, dup := subtasksByID[s.SubtaskID]; dup {
			return fmt.Errorf("%w: duplicate subtask_id %q", ErrInvalidEnvelope, s.SubtaskID)
		}
		subtasksByID[s.SubtaskID] = s
	}

	return validateGraphIntegrity(timersByID, subtasksByID)
}

func validateGraphIntegrity(timers map[string]WaitTimerSpec, subtasks map[string]DAGSubtask) error {
	// Verify every depends_on and blocked_by_timers target exists (fail-closed).
	for _, s := range subtasks {
		for _, dep := range s.DependsOn {
			if _, ok := subtasks[dep]; !ok {
				return fmt.Errorf("%w: %w: subtask %q depends on missing %q", ErrInvalidInput, ErrUnknownDAGReference, s.SubtaskID, dep)
			}
		}
		for _, tid := range s.BlockedByTimers {
			if _, ok := timers[tid]; !ok {
				return fmt.Errorf("%w: %w: subtask %q blocked by missing timer %q", ErrInvalidInput, ErrUnknownDAGReference, s.SubtaskID, tid)
			}
		}
	}

	// Iterative-safe bounded 3-color DFS (max depth <= MaxDAGSubtasks = 128).
	const (
		stateUnvisited = 0
		stateVisiting  = 1
		stateDone      = 2
	)
	color := make(map[string]int, len(subtasks))
	ids := make([]string, 0, len(subtasks))
	for id := range subtasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var visit func(id string) error
	visit = func(id string) error {
		color[id] = stateVisiting
		for _, dep := range subtasks[id].DependsOn {
			switch color[dep] {
			case stateVisiting:
				return fmt.Errorf("%w: %w: cycle involving %q -> %q", ErrInvalidInput, ErrWaitDAGCycle, id, dep)
			case stateUnvisited:
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		color[id] = stateDone
		return nil
	}
	for _, id := range ids {
		if color[id] == stateUnvisited {
			if err := visit(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// MarshalWaitDAGSnapshot validates and deterministically encodes a WaitDAGSnapshot.
// Empty slices serialize as [] rather than null for strict cross-language serde parity.
func MarshalWaitDAGSnapshot(snap WaitDAGSnapshot) ([]byte, error) {
	if err := ValidateWaitDAGSnapshot(snap); err != nil {
		return nil, err
	}
	cp := WaitDAGSnapshot{
		Schema:    snap.Schema,
		SessionID: snap.SessionID,
		Timers:    make([]WaitTimerSpec, len(snap.Timers)),
		Subtasks:  make([]DAGSubtask, len(snap.Subtasks)),
	}
	for i, t := range snap.Timers {
		cp.Timers[i] = cloneTimerSpec(t)
	}
	for i, s := range snap.Subtasks {
		cp.Subtasks[i] = cloneDAGSubtask(s)
	}
	sort.Slice(cp.Timers, func(i, j int) bool { return cp.Timers[i].TimerID < cp.Timers[j].TimerID })
	sort.Slice(cp.Subtasks, func(i, j int) bool { return cp.Subtasks[i].SubtaskID < cp.Subtasks[j].SubtaskID })

	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %v", ErrInvalidEnvelope, err)
	}
	if len(raw) > MaxDAGEnvelopeBytes {
		return nil, fmt.Errorf("%w: encoded snapshot %d bytes exceeds %d cap", ErrDAGLimitExceeded, len(raw), MaxDAGEnvelopeBytes)
	}
	return raw, nil
}

// UnmarshalWaitDAGSnapshot strictly decodes and validates a nexus.wait_state.v1 WaitDAG JSON payload.
func UnmarshalWaitDAGSnapshot(raw []byte) (WaitDAGSnapshot, error) {
	if len(raw) == 0 {
		return WaitDAGSnapshot{}, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if len(raw) > MaxDAGEnvelopeBytes {
		return WaitDAGSnapshot{}, fmt.Errorf("%w: payload %d bytes exceeds %d cap", ErrDAGLimitExceeded, len(raw), MaxDAGEnvelopeBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// SECURITY: reject unknown fields so tampered or drifted contract payloads fail closed (CWE-20).
	dec.DisallowUnknownFields()
	var snap WaitDAGSnapshot
	if err := dec.Decode(&snap); err != nil {
		return WaitDAGSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return WaitDAGSnapshot{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidEnvelope)
	}
	if snap.Timers == nil {
		snap.Timers = []WaitTimerSpec{}
	}
	if snap.Subtasks == nil {
		snap.Subtasks = []DAGSubtask{}
	}
	for i := range snap.Timers {
		if snap.Timers[i].WakeOn == nil {
			snap.Timers[i].WakeOn = []string{}
		}
	}
	for i := range snap.Subtasks {
		if snap.Subtasks[i].DependsOn == nil {
			snap.Subtasks[i].DependsOn = []string{}
		}
		if snap.Subtasks[i].BlockedByTimers == nil {
			snap.Subtasks[i].BlockedByTimers = []string{}
		}
	}
	if err := ValidateWaitDAGSnapshot(snap); err != nil {
		return WaitDAGSnapshot{}, err
	}
	return snap, nil
}

// WaitDAG manages bounded parallel timers (<= 32 active, 1..=900 s) and
// non-interrupting background subtasks (<= 128) for one session.
type WaitDAG struct {
	mu        sync.Mutex
	sessionID string
	timers    map[string]WaitTimerSpec
	subtasks  map[string]DAGSubtask
}

// NewWaitDAG constructs an empty validated WaitDAG for sessionID.
func NewWaitDAG(sessionID string) (*WaitDAG, error) {
	if !validDAGID(sessionID) {
		return nil, fmt.Errorf("%w: invalid session_id", ErrInvalidInput)
	}
	return &WaitDAG{
		sessionID: sessionID,
		timers:    make(map[string]WaitTimerSpec),
		subtasks:  make(map[string]DAGSubtask),
	}, nil
}

// ImportWaitDAGSnapshot constructs a WaitDAG from a strict nexus.wait_state.v1 JSON payload.
func ImportWaitDAGSnapshot(raw []byte) (*WaitDAG, error) {
	snap, err := UnmarshalWaitDAGSnapshot(raw)
	if err != nil {
		return nil, err
	}
	dag, err := NewWaitDAG(snap.SessionID)
	if err != nil {
		return nil, err
	}
	for _, t := range snap.Timers {
		dag.timers[t.TimerID] = cloneTimerSpec(t)
	}
	for _, s := range snap.Subtasks {
		dag.subtasks[s.SubtaskID] = cloneDAGSubtask(s)
	}
	return dag, nil
}

// AddTimer registers a bounded timer (1..=900 s, max 32 active per session).
func (d *WaitDAG) AddTimer(spec WaitTimerSpec) error {
	if err := ValidateDAGTimerSpec(spec); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.timers[spec.TimerID]; exists {
		return fmt.Errorf("%w: duplicate timer_id %q", ErrInvalidInput, spec.TimerID)
	}
	if len(d.timers) >= MaxDAGStoredTimers {
		return fmt.Errorf("%w: stored timer count exceeds %d cap", ErrDAGLimitExceeded, MaxDAGStoredTimers)
	}
	if spec.Active && d.activeTimerCountLocked() >= MaxDAGTimersPerSession {
		return fmt.Errorf("%w: %w", ErrDAGLimitExceeded, ErrParallelTimerLimitExceeded32)
	}
	d.timers[spec.TimerID] = cloneTimerSpec(spec)
	return nil
}

// AddSubtask registers one subtask node (max 128 subtasks per session).
func (d *WaitDAG) AddSubtask(task DAGSubtask) error {
	if err := validateDAGSubtaskFields(task); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.subtasks[task.SubtaskID]; exists {
		return fmt.Errorf("%w: duplicate subtask_id %q", ErrInvalidInput, task.SubtaskID)
	}
	if len(d.subtasks) >= MaxDAGSubtasks {
		return fmt.Errorf("%w: %w", ErrDAGLimitExceeded, ErrSubtaskLimitExceeded128)
	}
	d.subtasks[task.SubtaskID] = cloneDAGSubtask(task)
	return nil
}

// CompleteSubtask marks an existing subtask as completed.
func (d *WaitDAG) CompleteSubtask(subtaskID string) error {
	if !validDAGID(subtaskID) {
		return fmt.Errorf("%w: invalid subtask_id %q", ErrInvalidInput, subtaskID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.subtasks[subtaskID]
	if !ok {
		return fmt.Errorf("%w: %w: subtask %q", ErrInvalidInput, ErrUnknownDAGReference, subtaskID)
	}
	s.Completed = true
	d.subtasks[subtaskID] = s
	return nil
}

// Tick advances all active timers deterministically by elapsedSecs and returns
// the sorted IDs of timers that expired during this step.
func (d *WaitDAG) Tick(elapsedSecs uint64) ([]string, error) {
	if elapsedSecs > MaxDAGTimerSecs {
		return nil, fmt.Errorf("%w: %w: tick %d", ErrInvalidInput, ErrDurationExceedsMax900s, elapsedSecs)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var expired []string
	for id, t := range d.timers {
		if !t.Active {
			continue
		}
		if elapsedSecs >= t.RemainingSecs {
			t.RemainingSecs = 0
			t.Active = false
			expired = append(expired, id)
		} else {
			t.RemainingSecs -= elapsedSecs
		}
		d.timers[id] = t
	}
	sort.Strings(expired)
	return expired, nil
}

// TriggerWakeEvent immediately resolves every active timer subscribed to eventID
// and returns both woken timer IDs and newly unblocked non-interrupting subtask IDs.
func (d *WaitDAG) TriggerWakeEvent(eventID string) (WakeResult, error) {
	if !validDAGID(eventID) {
		return WakeResult{}, fmt.Errorf("%w: invalid event_id %q", ErrInvalidInput, eventID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	beforeReady := d.readySetLocked()
	var woken []string
	for id, t := range d.timers {
		if !t.Active {
			continue
		}
		for _, sub := range t.WakeOn {
			if sub == eventID {
				t.Active = false
				t.RemainingSecs = 0
				d.timers[id] = t
				woken = append(woken, id)
				break
			}
		}
	}
	sort.Strings(woken)

	afterReady := d.readySetLocked()
	var unblocked []string
	for id := range afterReady {
		if !beforeReady[id] {
			unblocked = append(unblocked, id)
		}
	}
	sort.Strings(unblocked)
	if woken == nil {
		woken = []string{}
	}
	if unblocked == nil {
		unblocked = []string{}
	}
	return WakeResult{
		EventID:             eventID,
		WokenTimerIDs:       woken,
		UnblockedSubtaskIDs: unblocked,
	}, nil
}

// ScheduleNext validates graph integrity and selects the highest-priority
// unblocked, non-completed, non-interrupting subtask while timers tick (CCR-1).
func (d *WaitDAG) ScheduleNext() (WaitDAGScheduleResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := validateGraphIntegrity(d.timers, d.subtasks); err != nil {
		return WaitDAGScheduleResult{}, err
	}

	activeCount := d.activeTimerCountLocked()
	if activeCount > MaxDAGTimersPerSession {
		return WaitDAGScheduleResult{}, fmt.Errorf("%w: %w", ErrDAGLimitExceeded, ErrParallelTimerLimitExceeded32)
	}

	skipped := 0
	var readyIDs []string
	var best *DAGSubtask

	ids := make([]string, 0, len(d.subtasks))
	for id := range d.subtasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		s := d.subtasks[id]
		if !d.isSubtaskUnblockedLocked(s) {
			continue
		}
		// SECURITY / CCR-1: background tasks flagged interrupts_foreground never preempt the user window.
		if s.InterruptsForeground {
			skipped++
			continue
		}
		readyIDs = append(readyIDs, s.SubtaskID)
		if best == nil || s.Priority > best.Priority || (s.Priority == best.Priority && s.SubtaskID < best.SubtaskID) {
			cp := s
			best = &cp
		}
	}

	var selected *string
	if best != nil {
		id := best.SubtaskID
		selected = &id
	}
	if readyIDs == nil {
		readyIDs = []string{}
	}
	return WaitDAGScheduleResult{
		SelectedSubtaskID:   selected,
		ActiveTimerCount:    activeCount,
		SkippedInterrupting: skipped,
		ReadySubtaskIDs:     readyIDs,
	}, nil
}

// ExportSnapshot returns a sorted, validated nexus.wait_state.v1 WaitDAGSnapshot.
func (d *WaitDAG) ExportSnapshot() (WaitDAGSnapshot, error) {
	d.mu.Lock()
	timers := make([]WaitTimerSpec, 0, len(d.timers))
	for _, t := range d.timers {
		timers = append(timers, cloneTimerSpec(t))
	}
	subtasks := make([]DAGSubtask, 0, len(d.subtasks))
	for _, s := range d.subtasks {
		subtasks = append(subtasks, cloneDAGSubtask(s))
	}
	sessionID := d.sessionID
	d.mu.Unlock()

	sort.Slice(timers, func(i, j int) bool { return timers[i].TimerID < timers[j].TimerID })
	sort.Slice(subtasks, func(i, j int) bool { return subtasks[i].SubtaskID < subtasks[j].SubtaskID })
	snap := WaitDAGSnapshot{
		Schema:    WaitStateSchemaV1,
		SessionID: sessionID,
		Timers:    timers,
		Subtasks:  subtasks,
	}
	if err := ValidateWaitDAGSnapshot(snap); err != nil {
		return WaitDAGSnapshot{}, err
	}
	return snap, nil
}

func (d *WaitDAG) activeTimerCountLocked() int {
	n := 0
	for _, t := range d.timers {
		if t.Active {
			n++
		}
	}
	return n
}

func (d *WaitDAG) isSubtaskUnblockedLocked(s DAGSubtask) bool {
	if s.Completed {
		return false
	}
	for _, dep := range s.DependsOn {
		ds, ok := d.subtasks[dep]
		if !ok || !ds.Completed {
			return false
		}
	}
	for _, tid := range s.BlockedByTimers {
		t, ok := d.timers[tid]
		if !ok || t.Active {
			return false
		}
	}
	return true
}

func (d *WaitDAG) readySetLocked() map[string]bool {
	out := make(map[string]bool)
	for id, s := range d.subtasks {
		if d.isSubtaskUnblockedLocked(s) && !s.InterruptsForeground {
			out[id] = true
		}
	}
	return out
}
