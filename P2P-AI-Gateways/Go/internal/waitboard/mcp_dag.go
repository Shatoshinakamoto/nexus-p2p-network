// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waitboard/mcp_dag.go
// Purpose: Tenant-isolated WaitDAG v2 session management backing the 3 native
//          MCP tools (nexus_wait_dag_plan, nexus_wait_dag_step,
//          nexus_wait_dag_wake) and authenticated HTTP routes (WAIT-06..10,
//          NXH-CON-03).
//
// Capability contract:
//   - needs: Board, WaitDAG, WaitTimerSpec, DAGSubtask (same package, stdlib)
//   - fails: ErrInvalidInput, ErrInvalidEnvelope, ErrDAGLimitExceeded,
//            ErrNotFound, ErrDurationMustBePositive, ErrDurationExceedsMax900s,
//            ErrParallelTimerLimitExceeded32, ErrSubtaskLimitExceeded128,
//            ErrWaitDAGCycle, ErrUnknownDAGReference
//   - provide: MaxDAGsPerTenant, WaitDAGPlanRequest, WaitDAGPlanResult,
//              WaitDAGStepRequest, WaitDAGStepResult, WaitDAGWakeRequest,
//              WaitDAGWakeResult, (*Board).PlanWaitDAG, (*Board).StepWaitDAG,
//              (*Board).WakeWaitDAG, (*Board).ImportWaitDAG,
//              (*Board).ExportWaitDAG
//
// Security:
//   - CWE-639 / CWE-203: tenant key is bound strictly outside untrusted JSON;
//     missing and cross-tenant session lookups both return ErrNotFound.
//   - CWE-400: hard caps of 16 DAG sessions per tenant, 1..=900 s per timer,
//     <= 32 active parallel timers, and <= 128 subtasks per session.
//   - CCR-1 / CCR-5: lazy map allocation with zero idle goroutines; selected
//     subtasks always satisfy interrupts_foreground == false.
// =============================================================================

package waitboard

import (
	"fmt"
	"sort"
)

// MaxDAGsPerTenant caps concurrent WaitDAG v2 sessions stored per tenant (CWE-400).
const MaxDAGsPerTenant = 16

// WaitDAGPlanRequest creates or replaces one tenant-scoped WaitDAG v2 session.
type WaitDAGPlanRequest struct {
	SessionID string          `json:"session_id"`
	Timers    []WaitTimerSpec `json:"timers"`
	Subtasks  []DAGSubtask    `json:"subtasks"`
}

// WaitDAGPlanResult reports the validated snapshot and initial non-interrupting decision.
type WaitDAGPlanResult struct {
	SessionID            string                `json:"session_id"`
	Schema               string                `json:"schema"`
	Snapshot             WaitDAGSnapshot       `json:"snapshot"`
	Schedule             WaitDAGScheduleResult `json:"schedule"`
	InterruptsForeground bool                  `json:"interrupts_foreground"`
}

// WaitDAGStepRequest advances active timers and/or marks a subtask complete in a session.
type WaitDAGStepRequest struct {
	SessionID         string `json:"session_id"`
	ElapsedSecs       uint64 `json:"elapsed_secs"`
	CompleteSubtaskID string `json:"complete_subtask_id,omitempty"`
}

// WaitDAGStepResult reports expired timers and the next non-interrupting branch selection.
type WaitDAGStepResult struct {
	SessionID            string                `json:"session_id"`
	ExpiredTimerIDs      []string              `json:"expired_timer_ids"`
	CompletedSubtaskID   string                `json:"completed_subtask_id,omitempty"`
	Schedule             WaitDAGScheduleResult `json:"schedule"`
	InterruptsForeground bool                  `json:"interrupts_foreground"`
}

// WaitDAGWakeRequest signals an event ID inside one tenant-owned WaitDAG v2 session.
type WaitDAGWakeRequest struct {
	SessionID string `json:"session_id"`
	EventID   string `json:"event_id"`
}

// WaitDAGWakeResult reports woken timers, unblocked subtasks, and the next branch selection.
type WaitDAGWakeResult struct {
	SessionID            string                `json:"session_id"`
	Wake                 WakeResult            `json:"wake"`
	Schedule             WaitDAGScheduleResult `json:"schedule"`
	InterruptsForeground bool                  `json:"interrupts_foreground"`
}

func (b *Board) lookupDAG(tenant, sessionID string) (*WaitDAG, error) {
	if !validID(tenant) || !validDAGID(sessionID) {
		return nil, ErrNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dagsByTenant == nil {
		return nil, ErrNotFound
	}
	dag, ok := b.dagsByTenant[tenant][sessionID]
	if !ok {
		return nil, ErrNotFound
	}
	return dag, nil
}

// PlanWaitDAG validates a nexus.wait_state.v1 WaitDAG plan (1..=900 s timers,
// <= 32 active parallel timers, <= 128 subtasks, acyclic graph), stores it
// under tenant/session_id, and returns the initial non-interrupting schedule.
func (b *Board) PlanWaitDAG(tenant string, req WaitDAGPlanRequest) (WaitDAGPlanResult, error) {
	if !validID(tenant) {
		return WaitDAGPlanResult{}, fmt.Errorf("%w: invalid tenant id", ErrInvalidInput)
	}
	timers := req.Timers
	if timers == nil {
		timers = []WaitTimerSpec{}
	}
	subtasks := req.Subtasks
	if subtasks == nil {
		subtasks = []DAGSubtask{}
	}
	snap := WaitDAGSnapshot{
		Schema:    WaitStateSchemaV1,
		SessionID: req.SessionID,
		Timers:    timers,
		Subtasks:  subtasks,
	}
	if err := ValidateWaitDAGSnapshot(snap); err != nil {
		return WaitDAGPlanResult{}, err
	}

	dag, err := NewWaitDAG(snap.SessionID)
	if err != nil {
		return WaitDAGPlanResult{}, err
	}
	for _, t := range snap.Timers {
		if err := dag.AddTimer(t); err != nil {
			return WaitDAGPlanResult{}, err
		}
	}
	for _, s := range snap.Subtasks {
		if err := dag.AddSubtask(s); err != nil {
			return WaitDAGPlanResult{}, err
		}
	}
	sched, err := dag.ScheduleNext()
	if err != nil {
		return WaitDAGPlanResult{}, err
	}
	exported, err := dag.ExportSnapshot()
	if err != nil {
		return WaitDAGPlanResult{}, err
	}

	b.mu.Lock()
	if b.dagsByTenant == nil {
		b.dagsByTenant = make(map[string]map[string]*WaitDAG)
	}
	tenantDAGs := b.dagsByTenant[tenant]
	if tenantDAGs == nil {
		tenantDAGs = make(map[string]*WaitDAG)
		b.dagsByTenant[tenant] = tenantDAGs
	}
	if _, exists := tenantDAGs[snap.SessionID]; !exists && len(tenantDAGs) >= MaxDAGsPerTenant {
		b.mu.Unlock()
		return WaitDAGPlanResult{}, fmt.Errorf("%w: max %d wait dag sessions per tenant", ErrDAGLimitExceeded, MaxDAGsPerTenant)
	}
	tenantDAGs[snap.SessionID] = dag
	b.mu.Unlock()

	return WaitDAGPlanResult{
		SessionID:            exported.SessionID,
		Schema:               exported.Schema,
		Snapshot:             exported,
		Schedule:             sched,
		InterruptsForeground: false,
	}, nil
}

// StepWaitDAG advances active timers by elapsed_secs (0..=900) and optionally
// marks a subtask complete, returning the next interrupts_foreground=false branch.
func (b *Board) StepWaitDAG(tenant string, req WaitDAGStepRequest) (WaitDAGStepResult, error) {
	if req.ElapsedSecs > MaxDAGTimerSecs {
		return WaitDAGStepResult{}, fmt.Errorf("%w: %w: elapsed_secs %d", ErrInvalidInput, ErrDurationExceedsMax900s, req.ElapsedSecs)
	}
	dag, err := b.lookupDAG(tenant, req.SessionID)
	if err != nil {
		return WaitDAGStepResult{}, err
	}
	if req.CompleteSubtaskID != "" {
		if err := dag.CompleteSubtask(req.CompleteSubtaskID); err != nil {
			return WaitDAGStepResult{}, err
		}
	}
	expired := []string{}
	if req.ElapsedSecs > 0 {
		exp, err := dag.Tick(req.ElapsedSecs)
		if err != nil {
			return WaitDAGStepResult{}, err
		}
		if len(exp) > 0 {
			expired = exp
			sort.Strings(expired)
		}
	}
	sched, err := dag.ScheduleNext()
	if err != nil {
		return WaitDAGStepResult{}, err
	}
	return WaitDAGStepResult{
		SessionID:            req.SessionID,
		ExpiredTimerIDs:      expired,
		CompletedSubtaskID:   req.CompleteSubtaskID,
		Schedule:             sched,
		InterruptsForeground: false,
	}, nil
}

// WakeWaitDAG signals event_id inside a tenant-owned WaitDAG v2 session,
// waking subscribed timers and returning the next interrupts_foreground=false branch.
func (b *Board) WakeWaitDAG(tenant string, req WaitDAGWakeRequest) (WaitDAGWakeResult, error) {
	dag, err := b.lookupDAG(tenant, req.SessionID)
	if err != nil {
		return WaitDAGWakeResult{}, err
	}
	wakeRes, err := dag.TriggerWakeEvent(req.EventID)
	if err != nil {
		return WaitDAGWakeResult{}, err
	}
	sched, err := dag.ScheduleNext()
	if err != nil {
		return WaitDAGWakeResult{}, err
	}
	return WaitDAGWakeResult{
		SessionID:            req.SessionID,
		Wake:                 wakeRes,
		Schedule:             sched,
		InterruptsForeground: false,
	}, nil
}

// ImportWaitDAG strictly decodes a nexus.wait_state.v1 JSON payload (<= 64 KiB,
// no unknown fields, no trailing tokens, 1..=900 s timers, <= 32 active parallel
// timers, <= 128 subtasks, acyclic graph), stores it under tenant/session_id,
// and returns the validated snapshot and initial non-interrupting schedule.
func (b *Board) ImportWaitDAG(tenant string, raw []byte) (WaitDAGPlanResult, error) {
	if !validID(tenant) {
		return WaitDAGPlanResult{}, fmt.Errorf("%w: invalid tenant id", ErrInvalidInput)
	}
	dag, err := ImportWaitDAGSnapshot(raw)
	if err != nil {
		return WaitDAGPlanResult{}, err
	}
	sched, err := dag.ScheduleNext()
	if err != nil {
		return WaitDAGPlanResult{}, err
	}
	exported, err := dag.ExportSnapshot()
	if err != nil {
		return WaitDAGPlanResult{}, err
	}

	b.mu.Lock()
	if b.dagsByTenant == nil {
		b.dagsByTenant = make(map[string]map[string]*WaitDAG)
	}
	tenantDAGs := b.dagsByTenant[tenant]
	if tenantDAGs == nil {
		tenantDAGs = make(map[string]*WaitDAG)
		b.dagsByTenant[tenant] = tenantDAGs
	}
	if _, exists := tenantDAGs[exported.SessionID]; !exists && len(tenantDAGs) >= MaxDAGsPerTenant {
		b.mu.Unlock()
		return WaitDAGPlanResult{}, fmt.Errorf("%w: max %d wait dag sessions per tenant", ErrDAGLimitExceeded, MaxDAGsPerTenant)
	}
	tenantDAGs[exported.SessionID] = dag
	b.mu.Unlock()

	return WaitDAGPlanResult{
		SessionID:            exported.SessionID,
		Schema:               exported.Schema,
		Snapshot:             exported,
		Schedule:             sched,
		InterruptsForeground: false,
	}, nil
}

// ExportWaitDAG returns a deterministic, validated nexus.wait_state.v1 snapshot
// for a tenant-owned session. Malformed session IDs return ErrInvalidInput;
// missing and cross-tenant valid session IDs return uniform ErrNotFound (CWE-639).
func (b *Board) ExportWaitDAG(tenant, sessionID string) (WaitDAGSnapshot, error) {
	if !validID(tenant) || !validDAGID(sessionID) {
		return WaitDAGSnapshot{}, fmt.Errorf("%w: invalid session_id", ErrInvalidInput)
	}
	dag, err := b.lookupDAG(tenant, sessionID)
	if err != nil {
		return WaitDAGSnapshot{}, err
	}
	return dag.ExportSnapshot()
}
