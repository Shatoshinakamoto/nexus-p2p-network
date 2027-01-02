// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waitboard/mcp.go
// Purpose: Native MCP tool definitions and tenant-isolated dispatcher for
//          WaitBoard (U40 / WAIT-04), enabling models to schedule parallel
//          non-interrupting wait timers (1..=900 s), subscribe to events, cancel
//          timers, and query ready unblocked tasks.
// Security:
//   - CWE-639 / CWE-203: tenant is bound strictly outside untrusted tool JSON.
//   - CWE-20 / CWE-400: DisallowUnknownFields, trailing token check, 1..=900 s
//     cap, max 16 active timers per tenant, max 256 ready tasks.
// =============================================================================

package waitboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const maxMCPReadyTasks = 256

// ErrUnknownMCPTool is returned for unrecognized wait MCP tool names.
var ErrUnknownMCPTool = errors.New("waitboard: unknown mcp tool")

// MCPToolSchema describes one WaitBoard MCP tool contract.
type MCPToolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// MCPTools returns the 8 native MCP tool schemas for WaitBoard and WaitDAG v2.
func MCPTools() []MCPToolSchema {
	return []MCPToolSchema{
		{
			Name:        "nexus_wait_register",
			Description: "Register a bounded non-interrupting parallel wait timer (1..=900 s, max 16 active per tenant) with optional wake_on event IDs.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"label", "duration_secs"},
				"properties": map[string]any{
					"label":         map[string]any{"type": "string", "minLength": 1, "maxLength": MaxLabelBytes},
					"duration_secs": map[string]any{"type": "integer", "minimum": 1, "maximum": int64(MaxDuration / time.Second)},
					"wake_on":       map[string]any{"type": "array", "maxItems": MaxEventIDs, "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "nexus_wait_list",
			Description: "List active and resolved wait timers owned by the authenticated tenant.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		},
		{
			Name:        "nexus_wait_cancel",
			Description: "Cancel a wait timer owned by the authenticated tenant.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"wait_id"},
				"properties": map[string]any{
					"wait_id": map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
				},
			},
		},
		{
			Name:        "nexus_wait_event",
			Description: "Signal an event ID to wake all tenant-owned wait timers subscribed to that event.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"event_id"},
				"properties": map[string]any{
					"event_id": map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
				},
			},
		},
		{
			Name:        "nexus_wait_ready",
			Description: "Filter tasks whose blocked_by wait timer IDs have resolved.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"tasks"},
				"properties": map[string]any{
					"tasks": map[string]any{
						"type":     "array",
						"maxItems": maxMCPReadyTasks,
					},
				},
			},
		},
		{
			Name:        "nexus_wait_dag_plan",
			Description: "Create or replace a tenant-scoped WaitDAG v2 session enforcing 1..=900 s timers, <= 32 parallel active timers, <= 128 subtasks, and non-interrupting branch selection.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
					"timers":     map[string]any{"type": "array", "maxItems": MaxDAGStoredTimers},
					"subtasks":   map[string]any{"type": "array", "maxItems": MaxDAGSubtasks},
				},
			},
		},
		{
			Name:        "nexus_wait_dag_step",
			Description: "Advance active timers (0..=900 s) and/or complete a subtask in a tenant-owned WaitDAG v2 session, returning the next interrupts_foreground=false branch.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"session_id"},
				"properties": map[string]any{
					"session_id":          map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
					"elapsed_secs":        map[string]any{"type": "integer", "minimum": 0, "maximum": int64(MaxDAGTimerSecs)},
					"complete_subtask_id": map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
				},
			},
		},
		{
			Name:        "nexus_wait_dag_wake",
			Description: "Signal an event_id in a tenant-owned WaitDAG v2 session to wake subscribed timers and select the next interrupts_foreground=false branch.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"session_id", "event_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
					"event_id":   map[string]any{"type": "string", "minLength": 1, "maxLength": MaxIDBytes},
				},
			},
		},
	}
}

func decodeStrictArg(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON data", ErrInvalidInput)
	}
	return nil
}

// DispatchMCPTool executes one nexus_wait_* MCP call strictly scoped to tenant.
func (b *Board) DispatchMCPTool(tenant, toolName string, rawArgs json.RawMessage) (map[string]any, error) {
	switch toolName {
	case "nexus_wait_register":
		var args struct {
			Label        string   `json:"label"`
			DurationSecs int64    `json:"duration_secs"`
			WakeOn       []string `json:"wake_on"`
		}
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		if args.DurationSecs < 1 || args.DurationSecs > int64(MaxDuration/time.Second) {
			return nil, fmt.Errorf("%w: duration_secs must be 1..900", ErrInvalidInput)
		}
		snap, _, err := b.Register(Request{
			Tenant:   tenant,
			Label:    args.Label,
			Duration: time.Duration(args.DurationSecs) * time.Second,
			WakeOn:   args.WakeOn,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "wait": snap, "max_active": MaxActivePerTenant}, nil

	case "nexus_wait_list":
		var empty struct{}
		if err := decodeStrictArg(rawArgs, &empty); err != nil {
			return nil, err
		}
		waits := b.List(tenant)
		return map[string]any{"ok": true, "count": len(waits), "waits": waits}, nil

	case "nexus_wait_cancel":
		var args struct {
			WaitID string `json:"wait_id"`
		}
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		snap, err := b.Cancel(tenant, args.WaitID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "wait": snap}, nil

	case "nexus_wait_event":
		var args struct {
			EventID string `json:"event_id"`
		}
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		woken, err := b.ResolveEvent(tenant, args.EventID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "woken_count": len(woken), "woken": woken}, nil

	case "nexus_wait_ready":
		var args struct {
			Tasks []Task `json:"tasks"`
		}
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		if len(args.Tasks) > maxMCPReadyTasks {
			return nil, fmt.Errorf("%w: too many tasks", ErrInvalidInput)
		}
		ready := b.ReadyTasks(tenant, args.Tasks)
		ids := make([]string, 0, len(ready))
		for _, t := range ready {
			ids = append(ids, t.ID)
		}
		return map[string]any{"ok": true, "ready_ids": ids}, nil

	case "nexus_wait_dag_plan":
		var args WaitDAGPlanRequest
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		res, err := b.PlanWaitDAG(tenant, args)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ok":                    true,
			"session_id":            res.SessionID,
			"schema":                res.Schema,
			"snapshot":              res.Snapshot,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		}, nil

	case "nexus_wait_dag_step":
		var args WaitDAGStepRequest
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		res, err := b.StepWaitDAG(tenant, args)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ok":                    true,
			"session_id":            res.SessionID,
			"expired_timer_ids":     res.ExpiredTimerIDs,
			"completed_subtask_id":  res.CompletedSubtaskID,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		}, nil

	case "nexus_wait_dag_wake":
		var args WaitDAGWakeRequest
		if err := decodeStrictArg(rawArgs, &args); err != nil {
			return nil, err
		}
		res, err := b.WakeWaitDAG(tenant, args)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ok":                    true,
			"session_id":            res.SessionID,
			"wake":                  res.Wake,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		}, nil

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownMCPTool, toolName)
	}
}
