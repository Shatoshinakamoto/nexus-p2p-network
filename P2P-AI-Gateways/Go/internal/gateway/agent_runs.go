// agent_runs.go keeps durable agent runs: the run records and their append-only event logs
// (MASTER-TODO section 4, slices E1, E2 (approvals, agent_runs_approvals.go) and E3 (artifacts,
// agent_runs_artifacts.go); design record docs/features/files-workspaces-agents-mcp-design.md
// decision D9; spec docs/GO_FILE_AGENT_HERMES_API.md section 9; guide docs/features/agent-runs.md).
//
// A run is a model working on a project for several steps: the gateway asks the model, runs
// the workspace tools it proposes (node_workspace_tools.go) and feeds the results back, until
// the model answers without a tool call, a limit is reached or the run is cancelled. The
// executor is in agent_runs_exec.go, the HTTP routes in agent_runs_api.go.
//
// On disk (GATEWAY_WORKSPACE_DIR/agent-runs, folder 0700, files 0600):
//
//	run_<32 hex>.json     the record (state, counters, final answer), replaced atomically
//	run_<32 hex>.events   the event log: one JSON object per line, sequence numbers from 1
//
// Inputs / trust boundaries: records and events are written by this gateway only; at start
// they are read back and checked (names, ids, sizes), and a run that was still active is
// marked failed (gateway_restarted), because the prompt it needs is never stored.
//
// SECURITY controls:
//   - Privacy: the prompt and the tool results are kept in memory only, never written to
//     disk; events carry metadata only (step, tool name, access, codes, sizes), never
//     prompts, model text or file contents (spec section 9, NIST AU-3, CWE-532).
//   - Bounded resources: active runs per key and per gateway, stored runs per key, events per
//     run, event log size read at start, retention of finished runs, and event streams per
//     key and per gateway are all capped (CWE-400, CWE-770, NIST SC-5).
//   - Integrity: records are replaced with an owner-only temporary file, fsync and rename
//     (writeFileAtomic); an event log ending in a partial line (a crash) is cut back to the
//     last whole line; unreadable records stop start-up (fail closed, CWE-636).
//   - Object-level access: every read goes through ownerOK (the owner key, or an admin key);
//     other keys get the same 404 as an unknown id (CWE-639, OWASP API1).
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/guardrail"
)

// Run states. queued and running are active; the other three are terminal.
const (
	agentQueued    = "queued"
	agentRunning   = "running"
	agentCompleted = "completed"
	agentFailed    = "failed"
	agentCancelled = "cancelled"
)

// Limits of agent runs. Variables so tests can lower them.
var (
	// agentDefaultSteps, agentMaxSteps: model calls per run (max_steps).
	agentDefaultSteps = 8
	agentMaxSteps     = 32
	// agentDefaultTimeout, agentMinTimeout, agentMaxTimeout: the run's deadline (timeout_s).
	agentDefaultTimeout = 10 * time.Minute
	agentMinTimeout     = 10 * time.Second
	agentMaxTimeout     = time.Hour
	// agentMaxActivePerKey, agentMaxActive: queued or running runs.
	agentMaxActivePerKey = 2
	agentMaxActive       = 32
	// agentMaxStoredPerKey: finished runs kept per key; the oldest finished one is removed
	// when a new run would exceed it.
	agentMaxStoredPerKey = 200
	// agentRetention: finished runs are removed this long after they end (swept hourly).
	agentRetention  = 7 * 24 * time.Hour
	agentSweepEvery = time.Hour
	// agentMaxEvents: events per run. With the other caps a run writes at most a few hundred;
	// events past the cap are dropped and counted (terminal events are always written).
	agentMaxEvents = 1024
	// agentMaxEventBytes bounds one encoded event (payloads are small metadata).
	agentMaxEventBytes = 4096
	// agentMaxStreamsPerKey, agentMaxStreams: open GET .../events streams.
	agentMaxStreamsPerKey = 4
	agentMaxStreams       = 64
	// agentMaxResultBytes: the final answer kept in the record (longer answers are cut).
	agentMaxResultBytes = 64 << 10
)

// agentRunIDRe is the form of a run id: "run_" and 32 lowercase hex digits (128 random bits).
var agentRunIDRe = regexp.MustCompile(`^run_[0-9a-f]{32}$`)

// agentEventTypes lists the event types this gateway writes (spec section 9 names).
var agentEventTypes = map[string]bool{
	"run.created": true, "run.queued": true, "inference.started": true, "inference.completed": true,
	"tool.proposed": true, "tool.approval_required": true, "tool.started": true, "tool.completed": true, "tool.failed": true,
	"artifact.created": true, "tool.text_calls": true, "run.nudged": true, "context.condensed": true, "context.injected": true, "run.completed": true, "run.failed": true, "run.cancelled": true,
	// Small-model helpers and environment awareness (agent_args.go, agent_shortlist.go, agent_examples.go,
	// agent_repair.go, agent_environment.go). TestAgentEventTypesCoverEveryEmit keeps this list complete: a type
	// that is emitted but not listed here would be dropped without a trace.
	// Approval window and run trees (approval_window.go, run_tree.go; ADR-060).
	"tool.window_approved": true, "tool.window_held": true, "run.child_started": true, "run.child_finished": true, "run.child_waiting": true,
	"run.small_model": true, "run.environment": true, "run.os_baseline": true, "run.experience_hint": true, "tools.shortlisted": true, "tool.cleaned": true, "tool.repair": true,
	// Autopilot auto-test (GATEWAY_AUTOPILOT_AUTO_TEST): the executor ran the tests after a step that changed a file.
	"tool.auto_test": true,
	// NR-5 until-solved / ladder-bounce (run_route.go): the run moved to another tier rung after a test result.
	"route.climbed": true,
	// Agent guardrail (agent_guardrail.go, GATEWAY_AGENT_GUARDRAIL=on): one hash-chained decision per call.
	"tool.guard": true,
}

// agentRun is a run's record. The JSON form is the file on disk; view builds the API answer.
type agentRun struct {
	ID        string   `json:"id"`
	KeyID     string   `json:"key_id"`
	ProjectID string   `json:"project_id"`
	Model     string   `json:"model"`
	Tools     []string `json:"tools"`
	// Guard is the guardrail summary (agent_guardrail.go): counts and the audit chain head; nil when off.
	Guard *agentGuardSummary `json:"guardrail,omitempty"`
	// Bundle is the tool bundle the run named (tool_bundles.go), with the tools it left out; nil without one.
	Bundle *agentRunBundle `json:"bundle,omitempty"`
	// OS is the operating system the run asked for ("linux", "windows" or "macos", runOSFromBody); "" when it named
	// none. "macos" runs on Linux as a labelled baseline (runOSBaseline).
	OS    string `json:"os,omitempty"`
	State string `json:"state"`
	// Error is a fixed reason code when the run failed (never an error text).
	Error    string `json:"error,omitempty"`
	MaxSteps int    `json:"max_steps"`
	// MaxToolCalls is the soft tool budget (0 = none): calls past it get tool_budget_exhausted.
	MaxToolCalls int `json:"max_tool_calls,omitempty"`
	TimeoutS     int `json:"timeout_s"`
	// ApprovalTimeoutS is how long a write call waits for a decision (runs with write tools).
	ApprovalTimeoutS int `json:"approval_timeout_s,omitempty"`
	// Pending is the write call waiting for a decision, if any (slice E2; no arguments here).
	Pending          *agentPending `json:"pending_approval,omitempty"`
	Steps            int           `json:"steps"`
	ToolCalls        int           `json:"tool_calls"`
	PromptTokens     int           `json:"prompt_tokens"`
	CompletionTokens int           `json:"completion_tokens"`
	// Result is the model's final answer (at most agentMaxResultBytes).
	Result          string `json:"result,omitempty"`
	ResultTruncated bool   `json:"result_truncated,omitempty"`
	CreatedAt       int64  `json:"created_at"`
	StartedAt       int64  `json:"started_at,omitempty"`
	FinishedAt      int64  `json:"finished_at,omitempty"`
	// Events is the number of events in the log; EventsDropped those over agentMaxEvents.
	Events        int `json:"events"`
	EventsDropped int `json:"events_dropped,omitempty"`
	// Trust is the node level the run needs (trust.go): the key's min_trust, raised by the
	// start request's X-P2P-Trust. Every model call and tool call of the run uses at least it.
	Trust string `json:"trust,omitempty"`
	// ModelEngine is the optional requested model engine filter ("nexus-proxy" or "ollama";
	// empty for "any", ADR-038 E2). ServedEngine records which engine kind actually served the
	// run's model steps ("nexus-proxy", "ollama", or "mixed"); never node names (CWE-200).
	ModelEngine  string `json:"model_engine,omitempty"`
	ServedEngine string `json:"served_model_engine,omitempty"`
	// Licence is the run's request-level licence constraint (page 12 / ADR-047), a narrow-only
	// override on top of the project's flow licence block: when present, agent runs enforce the
	// intersection of the project's flow constraint and this one (licence_flow_bridge.go,
	// stepLicence). It holds only registry flag names, license ids / SPDX expressions and use
	// names -- never prompt text, secrets or node names (CWE-20, CWE-863, CWE-532).
	// SECURITY: stored as an opaque JSON value so the run record stays schema-versioned; the
	// request is parsed and range-checked once, at start (agent_runs_api.go), so a key cannot
	// widen or re-write it mid-run the way a mutable body field could (NIST AC-3, AC-6).
	Licence any `json:"licence,omitempty"`
	// KeepArtifacts: the files the run writes are kept as artifacts (slice E3; on by default
	// for runs with write_file). Artifacts lists them (ids and workspace paths, never
	// content); the list is replaced, never changed in place (addArtifact).
	KeepArtifacts bool            `json:"keep_artifacts,omitempty"`
	Artifacts     []agentArtifact `json:"artifacts,omitempty"`
	// Writes counts the write calls that succeeded (any write tool).
	Writes int `json:"writes,omitempty"`
	// ReducedBytes counts the tool-output bytes the reducers kept out of the model's conversation
	// (GATEWAY_TOOL_OUTPUT_REDUCERS, tool_output_reducers.go); 0 when they are off.
	ReducedBytes int `json:"reduced_tool_bytes,omitempty"`
	// NetHosts are the hosts the run's owner approved for web_fetch in this run (net_tools.go; at
	// most netMaxHostsPerRun, replaced, never changed in place). WebContent is set once a page's
	// text is in the conversation: from then on nothing of this run is approved automatically
	// (missions.go; OWASP LLM01, LLM06).
	NetHosts   []string `json:"net_hosts,omitempty"`
	WebContent bool     `json:"web_content,omitempty"`
	// Connector fields (ADR-058 CN2, connector_tools.go). Connectors are the ids the run named; ConnectorTools the
	// tools it got from them (names and access only); ConnectorTrust and ConnectorApprovals the run's choices
	// (C2, C3); ConnectorCalls counts calls against MaxConnectorCalls; ConnectorReads lists the connectors whose
	// reads the owner approved for this run (reads_once). ConnectorData is set once a connector result is in the
	// conversation: from then on the trust floor applies and nothing is approved automatically.
	Connectors         []string             `json:"connectors,omitempty"`
	ConnectorTools     []agentConnectorTool `json:"connector_tools,omitempty"`
	ConnectorTrust     string               `json:"connector_trust,omitempty"`
	ConnectorApprovals string               `json:"connector_approvals,omitempty"`
	MaxConnectorCalls  int                  `json:"max_connector_calls,omitempty"`
	ConnectorCalls     int                  `json:"connector_calls,omitempty"`
	ConnectorReads     []string             `json:"connector_reads,omitempty"`
	// ToolShares are the N6 tool shares the run named and PeerTools the tools it got from them (tool_share.go).
	ToolShares    []string        `json:"tool_shares,omitempty"`
	PeerTools     []agentPeerTool `json:"peer_tools,omitempty"`
	ConnectorData bool            `json:"connector_data,omitempty"`
	// Run tree (ADR-060 BW2, run_tree.go). Parent is the mission or run this run belongs to (nil for a run a person
	// started without parent_run). Children counts the helpers spawn_agent started; ChildSteps and ChildTokens are
	// what they used: the steps count against this run's max_steps (shared limits, B4).
	Parent      *agentParent `json:"parent,omitempty"`
	Children    int          `json:"children,omitempty"`
	ChildSteps  int          `json:"child_steps,omitempty"`
	ChildTokens int          `json:"child_tokens,omitempty"`
}

func (r *agentRun) terminal() bool {
	return r.State == agentCompleted || r.State == agentFailed || r.State == agentCancelled
}

// view is the API form of a run; withResult adds the final answer of a completed run (lists
// leave it out to stay small).
// agentRunBundle records the bundle a run named: its name, version and the tools it left out.
type agentRunBundle struct {
	Name    string             `json:"name"`
	Version string             `json:"version"`
	Skipped []agentSkippedTool `json:"skipped,omitempty"`
}

// agentSkippedTool is a bundle tool a run did not get, with the fixed reason code.
type agentSkippedTool struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// skippedTools converts bundleTools' skipped list for the stored run.
func skippedTools(l []Map) []agentSkippedTool {
	out := make([]agentSkippedTool, 0, len(l))
	for _, m := range l {
		t, _ := m["tool"].(string)
		r, _ := m["reason"].(string)
		out = append(out, agentSkippedTool{Tool: t, Reason: r})
	}
	return out
}

// view is the bundle as the run view shows it (a copy, so callers cannot change the stored run).
func (b *agentRunBundle) view() Map {
	sk := make([]Map, 0, len(b.Skipped))
	for _, s := range b.Skipped {
		sk = append(sk, Map{"tool": s.Tool, "reason": s.Reason})
	}
	return Map{"name": b.Name, "version": b.Version, "skipped": sk}
}

func (r *agentRun) view(withResult bool) Map {
	m := Map{"object": "agent.run", "id": r.ID, "project_id": r.ProjectID, "model": r.Model,
		"tools": append([]string{}, r.Tools...), "state": r.State, "max_steps": r.MaxSteps, "max_tool_calls": r.MaxToolCalls, "timeout_s": r.TimeoutS,
		"steps": r.Steps, "tool_calls": r.ToolCalls, "events": r.Events, "created_at": r.CreatedAt,
		"usage": Map{"prompt_tokens": r.PromptTokens, "completion_tokens": r.CompletionTokens,
			"total_tokens": r.PromptTokens + r.CompletionTokens}}
	if r.Error != "" {
		m["error"] = Map{"code": r.Error}
	}
	if r.Trust != "" {
		m["trust"] = r.Trust // the level, never which node served the run (CWE-200)
	}
	if r.ModelEngine != "" {
		m["model_engine"] = r.ModelEngine
	}
	if r.ServedEngine != "" {
		m["served_model_engine"] = r.ServedEngine // engine kind only, never node names (CWE-200)
	}
	if r.Bundle != nil {
		m["bundle"] = r.Bundle.view()
	}
	if r.Guard != nil {
		m["guardrail"] = r.Guard.view()
	}
	if r.OS != "" {
		m["os"] = r.OS
		// A macOS run says that it was tested on Linux, not on macOS, so no reader takes it for a macOS result.
		if b := runOSBaseline(r.OS); b != nil {
			m["os_baseline"] = b
		}
	}
	if r.State == agentCompleted && withResult {
		m["result"] = r.Result
		m["result_truncated"] = r.ResultTruncated
	}
	if r.StartedAt != 0 {
		m["started_at"] = r.StartedAt
	}
	if r.FinishedAt != 0 {
		m["finished_at"] = r.FinishedAt
	}
	if r.EventsDropped > 0 {
		m["events_dropped"] = r.EventsDropped
	}
	if r.ApprovalTimeoutS > 0 {
		m["approval_timeout_s"] = r.ApprovalTimeoutS
	}
	if r.Pending != nil && !r.terminal() {
		p := *r.Pending
		m["pending_approval"] = p
	}
	if r.KeepArtifacts {
		m["keep_artifacts"], m["artifacts"] = true, len(r.Artifacts)
	}
	if len(r.NetHosts) > 0 {
		m["net_hosts"] = append([]string{}, r.NetHosts...)
	}
	if r.WebContent {
		m["web_content"] = true
	}
	if r.ReducedBytes > 0 {
		// Tool-output bytes the reducers kept out of the model's conversation (a count only, CWE-532).
		m["reduced_tool_bytes"] = r.ReducedBytes
	}
	if r.Parent != nil {
		m["parent"] = Map{"kind": r.Parent.Kind, "id": r.Parent.ID}
	}
	if r.Children > 0 {
		m["children"], m["child_steps"], m["child_tokens"] = r.Children, r.ChildSteps, r.ChildTokens
	}
	if len(r.ToolShares) > 0 {
		m["tool_shares"] = append([]string{}, r.ToolShares...)
	}
	if len(r.Connectors) > 0 {
		m["connectors"] = append([]string{}, r.Connectors...)
		m["connector_trust"], m["connector_approvals"] = r.ConnectorTrust, r.ConnectorApprovals
		m["max_connector_calls"], m["connector_calls"] = r.MaxConnectorCalls, r.ConnectorCalls
		m["connector_data"] = r.ConnectorData
	}
	return m
}

// agentEvent is one line of a run's event log (spec section 9 envelope, without the fields
// this gateway has no value for yet).
type agentEvent struct {
	EventID  string `json:"event_id"`
	RunID    string `json:"run_id"`
	Sequence int    `json:"sequence"`
	// Timestamp is unix milliseconds.
	Timestamp int64  `json:"timestamp"`
	Type      string `json:"type"`
	JobID     string `json:"job_id,omitempty"`
	ModelID   string `json:"model_id,omitempty"`
	Payload   Map    `json:"payload"`
}

// agentLive is the in-memory part of an active run.
type agentLive struct {
	cancel context.CancelCauseFunc
	events *os.File // the event log, open for appending
	// approval is the write call waiting for a decision (agent_runs_approvals.go), or nil.
	approval *agentApproval
	// guard is the run's guardrail (agent_guardrail.go), made at its first call when GATEWAY_AGENT_GUARDRAIL=on.
	guard *guardrail.Run
}

// agentStore holds every stored run of this gateway.
type agentStore struct {
	dir string
	now func() time.Time
	mu  sync.Mutex
	// runs are the records (copies are handed out); live the active runs.
	runs map[string]*agentRun
	live map[string]*agentLive
	// changed is closed and replaced whenever any run gets an event or changes state, so
	// event streams wake up (one channel: at most agentMaxStreams waiters).
	changed chan struct{}
	// streams counts open event streams per key and in total.
	streams     map[string]int
	streamTotal int
	closed      bool
	stop        chan struct{}
	wg          sync.WaitGroup // executors and the sweeper
}

var (
	errAgentLimit      = errors.New("too many active agent runs")
	errAgentKeyLimit   = errors.New("too many active agent runs for this key")
	errAgentClosed     = errors.New("the gateway is stopping")
	errAgentNotFound   = errors.New("no such agent run")
	errAgentStreams    = errors.New("too many open event streams")
	errAgentCancelled  = errors.New("cancelled by the client")
	errAgentDeadline   = errors.New("the run's deadline passed")
	errAgentStopping   = errors.New("the gateway is stopping")
	errAgentKeyRevoked = errors.New("the run's key was deleted")
)

// newAgentStore opens (or creates) the run folder and loads every record. A run that was
// active when the gateway stopped is marked failed with gateway_restarted.
//
// SECURITY: fail closed on a record that cannot be read or does not match its file name
// (CWE-636); stray files are ignored; temporary files left by a crash are removed.
func newAgentStore(dir string) (*agentStore, error) {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating agent run dir: %w", err)
	}
	s := &agentStore{dir: dir, now: time.Now, runs: map[string]*agentRun{}, live: map[string]*agentLive{},
		changed: make(chan struct{}), streams: map[string]int{}, stop: make(chan struct{})}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".tmp") {
			_ = os.Remove(filepath.Join(dir, name)) // a record write interrupted by a crash
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if e.IsDir() || id == name || !agentRunIDRe.MatchString(id) {
			continue
		}
		data, err := readCapped(filepath.Join(dir, name), 1<<20)
		if err != nil {
			return nil, fmt.Errorf("reading agent run %s: %w", id, err)
		}
		var r agentRun
		if err := json.Unmarshal(data, &r); err != nil || r.ID != id {
			return nil, fmt.Errorf("invalid agent run file %s", name)
		}
		n, err := s.repairEvents(id)
		if err != nil {
			return nil, fmt.Errorf("agent run %s events: %w", id, err)
		}
		r.Events = n
		s.runs[id] = &r
		if !r.terminal() {
			// The prompt was in memory only, so the run cannot go on: fail it.
			r.State, r.Error, r.FinishedAt = agentFailed, "gateway_restarted", s.now().Unix()
			if f, err := s.openEvents(id, false); err == nil {
				s.appendLocked(&r, f, "run.failed", "", Map{"code": r.Error})
				_ = f.Close()
			}
			if err := s.saveLocked(&r); err != nil {
				return nil, err
			}
		}
	}
	// Event logs without a record (a crash between the two writes of a new run).
	for _, e := range entries {
		id := strings.TrimSuffix(e.Name(), ".events")
		if id != e.Name() && agentRunIDRe.MatchString(id) && s.runs[id] == nil {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return s, nil
}

// initAgentRuns opens the run store when GATEWAY_AGENT_RUNS is on (called by New after the
// project store is open).
func (g *Gateway) initAgentRuns() error {
	if !g.Cfg.AgentRuns {
		return nil
	}
	st, err := newAgentStore(filepath.Join(g.Cfg.WorkspaceDir, "agent-runs"))
	if err != nil {
		return err
	}
	g.agents = st
	st.startSweeper()
	return nil
}

// readCapped reads a whole file of at most max bytes.
func readCapped(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if n > int64(max) {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return buf.Bytes(), nil
}

// repairEvents counts the whole lines of a run's event log and cuts a partial last line.
//
// SECURITY: the log is bounded (agentMaxEvents lines of agentMaxEventBytes); a larger one is
// refused rather than read into memory (CWE-400).
func (s *agentStore) repairEvents(id string) (int, error) {
	path := s.eventsPath(id)
	data, err := readCapped(path, agentMaxEvents*(agentMaxEventBytes+1)+agentMaxEventBytes)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	whole := bytes.LastIndexByte(data, '\n') + 1
	if whole != len(data) {
		if err := os.Truncate(path, int64(whole)); err != nil {
			return 0, err
		}
	}
	return bytes.Count(data[:whole], []byte{'\n'}), nil
}

func (s *agentStore) recordPath(id string) string { return filepath.Join(s.dir, id+".json") }
func (s *agentStore) eventsPath(id string) string { return filepath.Join(s.dir, id+".events") }

// peek returns a copy of a stored run by id without an access check, for the gateway's own bookkeeping (the
// experience store reads model and trust of runs the mission store already owns). nil when unknown or no store.
func (s *agentStore) peek(id string) *agentRun {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.runs[id]; r != nil {
		c := *r
		return &c
	}
	return nil
}

// openEvents opens a run's event log for appending; create makes a new one (and fails if
// the file exists).
func (s *agentStore) openEvents(id string, create bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_APPEND
	if create {
		flags |= os.O_CREATE | os.O_EXCL // SECURITY: never reuse another run's log (CWE-377)
	}
	return os.OpenFile(s.eventsPath(id), flags, 0o600)
}

// saveLocked writes a run's record. Caller holds s.mu (or owns the store during start-up).
func (s *agentStore) saveLocked(r *agentRun) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.recordPath(r.ID), data)
}

// appendLocked writes one event to f and counts it in r. Caller holds s.mu.
func (s *agentStore) appendLocked(r *agentRun, f *os.File, typ, jobID string, payload Map) {
	terminal := typ == "run.completed" || typ == "run.failed" || typ == "run.cancelled"
	if !agentEventTypes[typ] {
		return
	}
	if r.Events >= agentMaxEvents && !terminal {
		r.EventsDropped++
		return
	}
	if payload == nil {
		payload = Map{}
	}
	seq := r.Events + 1
	ev := agentEvent{EventID: fmt.Sprintf("%s-%d", r.ID, seq), RunID: r.ID, Sequence: seq,
		Timestamp: s.now().UnixMilli(), Type: typ, JobID: jobID, ModelID: r.Model, Payload: payload}
	line, err := json.Marshal(ev)
	if err != nil || len(line) > agentMaxEventBytes {
		// SECURITY: payloads are built by this gateway from bounded values; an oversized one
		// is a bug and is dropped rather than written (CWE-400).
		r.EventsDropped++
		return
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		log.Printf("agent runs: writing an event of %s failed", r.ID)
		r.EventsDropped++
		return
	}
	r.Events = seq
	if terminal {
		_ = f.Sync()
	}
}

// notifyLocked wakes the event streams. Caller holds s.mu.
func (s *agentStore) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// create stores a new run and registers it as active. run.created is its first event.
//
// SECURITY: the active-run caps are checked and the run registered in one critical
// section (CWE-362); the oldest finished run of the key is removed when the key would keep
// more than agentMaxStoredPerKey (CWE-400).
func (s *agentStore) create(r *agentRun, cancel context.CancelCauseFunc, payload Map) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errAgentClosed
	}
	if len(s.live) >= agentMaxActive {
		return errAgentLimit
	}
	stored, active := 0, 0
	var oldest *agentRun
	for _, x := range s.runs {
		if x.KeyID != r.KeyID {
			continue
		}
		stored++
		if !x.terminal() {
			active++
		} else if oldest == nil || x.CreatedAt < oldest.CreatedAt || (x.CreatedAt == oldest.CreatedAt && x.ID < oldest.ID) {
			oldest = x
		}
	}
	if active >= agentMaxActivePerKey {
		return errAgentKeyLimit
	}
	if stored >= agentMaxStoredPerKey && oldest != nil {
		s.removeLocked(oldest.ID)
	}
	f, err := s.openEvents(r.ID, true)
	if err != nil {
		return err
	}
	s.appendLocked(r, f, "run.created", "", payload)
	if err := s.saveLocked(r); err != nil {
		_ = f.Close()
		_ = os.Remove(s.eventsPath(r.ID))
		return err
	}
	c := *r
	s.runs[r.ID] = &c
	s.live[r.ID] = &agentLive{cancel: cancel, events: f}
	s.wg.Add(1) // the executor calls s.wg.Done when it returns
	s.notifyLocked()
	return nil
}

// removeLocked deletes a finished run's files and record. Caller holds s.mu.
func (s *agentStore) removeLocked(id string) {
	_ = os.Remove(s.recordPath(id))
	_ = os.Remove(s.eventsPath(id))
	delete(s.runs, id)
}

// emit appends an event to an active run's log and saves the record when update changed it
// (update may be nil). It does nothing once the run has finished.
func (s *agentStore) emit(id, typ, jobID string, payload Map, update func(r *agentRun)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, l := s.runs[id], s.live[id]
	if r == nil || l == nil {
		return
	}
	if update != nil {
		update(r)
	}
	if typ != "" {
		s.appendLocked(r, l.events, typ, jobID, payload)
	}
	if update != nil {
		if err := s.saveLocked(r); err != nil {
			log.Printf("agent runs: saving %s failed", id)
		}
	}
	s.notifyLocked()
}

// finish ends an active run: final state and code, its terminal event, the record saved and
// the event log closed. A run that already finished is left alone.
func (s *agentStore) finish(id, state, code string, update func(r *agentRun)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, l := s.runs[id], s.live[id]
	if r == nil || l == nil {
		return
	}
	if update != nil {
		update(r)
	}
	r.State, r.Error, r.FinishedAt = state, code, s.now().Unix()
	payload := Map{"steps": r.Steps, "tool_calls": r.ToolCalls}
	if code != "" {
		payload["code"] = code
	}
	typ := map[string]string{agentCompleted: "run.completed", agentFailed: "run.failed", agentCancelled: "run.cancelled"}[state]
	s.appendLocked(r, l.events, typ, "", payload)
	if err := s.saveLocked(r); err != nil {
		log.Printf("agent runs: saving %s failed", id)
	}
	_ = l.events.Close()
	delete(s.live, id)
	s.notifyLocked()
}

// stateOf returns run id's state, or "" when unknown.
func (s *agentStore) stateOf(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.runs[id]; r != nil {
		return r.State
	}
	return ""
}

// done is called by an executor when it returns.
func (s *agentStore) done() { s.wg.Done() }

// get returns a copy of a run the key may see.
func (s *agentStore) get(k *APIKey, id string) (*agentRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if !agentRunIDRe.MatchString(id) || r == nil || !ownerOK(k, r) {
		return nil, errAgentNotFound
	}
	c := *r
	c.Tools = append([]string{}, r.Tools...)
	return &c, nil
}

// ownerOK reports whether key k may see run r: its own key, or an admin key.
//
// SECURITY: object-level authorization on every run route (CWE-639, OWASP API1).
func ownerOK(k *APIKey, r *agentRun) bool { return k.ID == r.KeyID || k.Role == "admin" }

// list returns the key's runs, newest first (at most limit).
// agentAdminListMax caps GET /v1/admin/agents/runs.
const agentAdminListMax = 1000

// adminView lists every key's runs, newest first, with the owning key id and counts per state,
// for GET /v1/admin/agents/runs. SECURITY: run summaries only (view(false)): no prompt, result,
// tool arguments or which node served the run (CWE-200); at most limit rows (CWE-400).
func (s *agentStore) adminView(limit int) Map {
	s.mu.Lock()
	all := make([]agentRun, 0, len(s.runs))
	for _, r := range s.runs {
		all = append(all, *r)
	}
	s.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].CreatedAt != all[j].CreatedAt {
			return all[i].CreatedAt > all[j].CreatedAt
		}
		return all[i].ID > all[j].ID
	})
	states := Map{}
	waiting := 0
	for i := range all {
		states[all[i].State] = intOf(states[all[i].State]) + 1
		if all[i].Pending != nil && !all[i].terminal() {
			waiting++
		}
	}
	if len(all) > limit {
		all = all[:limit]
	}
	data := make([]Map, 0, len(all))
	for i := range all {
		v := all[i].view(false)
		v["key_id"] = all[i].KeyID
		data = append(data, v)
	}
	return Map{"object": "list", "data": data, "states": states, "waiting_approval": waiting, "replica_only": true}
}

func intOf(v any) int {
	n, _ := v.(int)
	return n
}

func (s *agentStore) list(k *APIKey, limit int) []*agentRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*agentRun{}
	for _, r := range s.runs {
		if r.KeyID == k.ID {
			c := *r
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// childSteps returns the steps the run's helpers used (run_tree.go); 0 for an unknown run.
func (s *agentStore) childSteps(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.runs[id]; r != nil {
		return r.ChildSteps
	}
	return 0
}

// cancel asks an active run to stop. It reports false when the run is not active.
func (s *agentStore) cancel(id string, cause error) bool {
	s.mu.Lock()
	l := s.live[id]
	s.mu.Unlock()
	if l == nil {
		return false
	}
	l.cancel(cause)
	return true
}

// watch returns a run's event count, whether it has finished, and a channel closed on the
// next change.
func (s *agentStore) watch(id string) (events int, terminal bool, changed <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if r == nil {
		return 0, true, s.changed
	}
	return r.Events, r.terminal(), s.changed
}

// openStream counts a new event stream of key k; the release func ends it.
//
// SECURITY: each stream holds a goroutine and an open file; the caps bound both (CWE-400).
func (s *agentStore) openStream(k *APIKey) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamTotal >= agentMaxStreams || s.streams[k.ID] >= agentMaxStreamsPerKey {
		return nil, errAgentStreams
	}
	s.streamTotal++
	s.streams[k.ID]++
	return func() {
		s.mu.Lock()
		s.streamTotal--
		if s.streams[k.ID]--; s.streams[k.ID] <= 0 {
			delete(s.streams, k.ID)
		}
		s.mu.Unlock()
	}, nil
}

// sweep removes finished runs that ended more than agentRetention ago.
func (s *agentStore) sweep() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := s.now().Add(-agentRetention).Unix()
	n := 0
	for id, r := range s.runs {
		if r.terminal() && s.live[id] == nil && r.FinishedAt < cut {
			s.removeLocked(id)
			n++
		}
	}
	return n
}

// startSweeper runs sweep now and every agentSweepEvery until close.
func (s *agentStore) startSweeper() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(agentSweepEvery)
		defer t.Stop()
		for {
			if n := s.sweep(); n > 0 {
				log.Printf("agent runs: removed %d finished run(s) past retention", n)
			}
			select {
			case <-s.stop:
				return
			case <-t.C:
			}
		}
	}()
}

// close refuses new runs, cancels the active ones (they fail with gateway_stopping) and
// waits for the executors and the sweeper until ctx ends.
func (s *agentStore) close(ctx context.Context) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	for _, l := range s.live {
		l.cancel(errAgentStopping)
	}
	s.notifyLocked()
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
