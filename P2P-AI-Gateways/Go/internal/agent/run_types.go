package agent

// run_types.go -- pure agent run state constants, run ID regex, event allow-list, and record views
// (moved from package gateway agent_runs.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import "regexp"

const (
	RunQueued    = "queued"
	RunRunning   = "running"
	RunCompleted = "completed"
	RunFailed    = "failed"
	RunCancelled = "cancelled"
)

// RunIDRe validates run ids: "run_" followed by 32 lowercase hex digits (128 random bits).
var RunIDRe = regexp.MustCompile(`^run_[0-9a-f]{32}$`)

// EventTypes is the closed allow-list of event types emitted by agent runs.
var EventTypes = map[string]bool{
	"run.created": true, "run.queued": true, "inference.started": true, "inference.completed": true,
	"tool.proposed": true, "tool.approval_required": true, "tool.started": true, "tool.completed": true, "tool.failed": true,
	"artifact.created": true, "tool.text_calls": true, "run.nudged": true, "context.condensed": true, "context.injected": true, "run.completed": true, "run.failed": true, "run.cancelled": true,
	"tool.window_approved": true, "tool.window_held": true, "run.child_started": true, "run.child_finished": true, "run.child_waiting": true,
	"run.small_model": true, "run.environment": true, "run.os_baseline": true, "run.experience_hint": true, "tools.shortlisted": true, "tool.cleaned": true, "tool.repair": true,
	"tool.auto_test":   true,
	"route.climbed":    true,
	"tool.guard":       true,
	"run.tools_run_on": true,
}

// RunBundle records the bundle a run named: its name, version, and skipped tools.
type RunBundle struct {
	Name    string        `json:"name"`
	Version string        `json:"version"`
	Skipped []SkippedTool `json:"skipped,omitempty"`
}

// View returns a copy of the bundle as shown in run views.
func (b *RunBundle) View() map[string]any {
	sk := make([]map[string]any, 0, len(b.Skipped))
	for _, s := range b.Skipped {
		sk = append(sk, map[string]any{"tool": s.Tool, "reason": s.Reason})
	}
	return map[string]any{"name": b.Name, "version": b.Version, "skipped": sk}
}

// SkippedTool is a bundle tool omitted from a run, with its fixed reason code.
type SkippedTool struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// SkippedTools converts raw skipped-tool maps into typed SkippedTool entries.
func SkippedTools(l []map[string]any) []SkippedTool {
	out := make([]SkippedTool, 0, len(l))
	for _, m := range l {
		t, _ := m["tool"].(string)
		r, _ := m["reason"].(string)
		out = append(out, SkippedTool{Tool: t, Reason: r})
	}
	return out
}

// Event is one line of a run's event log (spec section 9 envelope).
type Event struct {
	EventID   string         `json:"event_id"`
	RunID     string         `json:"run_id"`
	Sequence  int            `json:"sequence"`
	Timestamp int64          `json:"timestamp"`
	Type      string         `json:"type"`
	JobID     string         `json:"job_id,omitempty"`
	ModelID   string         `json:"model_id,omitempty"`
	Payload   map[string]any `json:"payload"`
}
