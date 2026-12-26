// workflow_task.go -- WFR-8 node-side workflow-v1 task admission, local policy enforcement,
// execution, replay protection, cancellation, and SHA-256 artifact receipt generation.
//
// Security controls (NIST AC-3, AC-6, CM-7, AU-9, SI-10; CWE-20, CWE-22, CWE-284, CWE-345, CWE-770):
//   - Deny by default: disabled unless WorkflowWorker.Enabled is true in node config.
//   - Strict envelope decoding via workflowcontract.DecodeStrict (no nulls or unknown fields). Double keys are refused by
//     the gateway: the signed command is already decoded when it gets here, so a double key can no longer be seen.
//   - Worker validates its own clock against lease expiry, binds WorkerID/JobID/TaskID, enforces capability
//     subsets, forbids arbitrary shell execution, enforces local network egress policy, and caps tokens/wall/bytes.
//   - Replay protection: bounded FIFO cache of seen lease IDs prevents stale or duplicated lease replay.
//   - A step with a model passes the same checks as an ordinary run (Authorize): the owner's mode, allowed and loaded
//     models and load limits, and it holds a slot of the executor while it runs (CWE-863, CWE-770, NIST AC-3, SC-5).
//   - Output artifacts are confined to safe single-segment filenames and sealed with SHA-256 digests.
package node

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/workflowcontract"
)

const (
	workflowFeature       = "workflow_v1"
	maxSeenWorkflowLeases = 1024
	defaultWFMaxTokens    = 8192
	defaultWFMaxWallMS    = 60_000
	defaultWFMaxArtifact  = 1 << 20
)

var (
	wfCapRe      = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	wfArtifactRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	wfIDRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// WorkflowWorkerConfig configures opt-in WFR-8 workflow-v1 task execution on the node.
type WorkflowWorkerConfig struct {
	Enabled             bool     `json:"enabled"`
	MaxTokens           int      `json:"max_tokens"`
	MaxWallMS           int64    `json:"max_wall_ms"`
	MaxArtifactBytes    int64    `json:"max_artifact_bytes"`
	AllowEgress         bool     `json:"allow_egress"`
	AllowedModels       []string `json:"allowed_models"`
	AllowedCapabilities []string `json:"allowed_capabilities"`
}

func validateWorkflowWorkerConfig(w *WorkflowWorkerConfig) error {
	if w == nil {
		return nil
	}
	if w.MaxTokens == 0 {
		w.MaxTokens = defaultWFMaxTokens
	}
	if w.MaxTokens < 1 || w.MaxTokens > 1_048_576 {
		return cfgErr("workflow_worker.max_tokens must be 1..1048576")
	}
	if w.MaxWallMS == 0 {
		w.MaxWallMS = defaultWFMaxWallMS
	}
	if w.MaxWallMS < 1 || w.MaxWallMS > 86_400_000 {
		return cfgErr("workflow_worker.max_wall_ms must be 1..86400000")
	}
	if w.MaxArtifactBytes == 0 {
		w.MaxArtifactBytes = defaultWFMaxArtifact
	}
	if w.MaxArtifactBytes < 1 || w.MaxArtifactBytes > 16_777_216 {
		return cfgErr("workflow_worker.max_artifact_bytes must be 1..16777216")
	}
	if len(w.AllowedCapabilities) > 64 {
		return cfgErr("workflow_worker.allowed_capabilities exceeds 64 entries")
	}
	for _, capName := range w.AllowedCapabilities {
		if !wfCapRe.MatchString(capName) {
			return cfgErr("workflow_worker.allowed_capabilities contains invalid capability %q", capName)
		}
		if isForbiddenShellCap(capName) {
			return cfgErr("workflow_worker.allowed_capabilities cannot permit arbitrary shell %q", capName)
		}
	}
	return nil
}

func isForbiddenShellCap(capName string) bool {
	c := strings.ToLower(strings.TrimSpace(capName))
	return c == "shell" || c == "exec.arbitrary" || c == "exec.shell" || strings.HasPrefix(c, "shell.") || c == "host.fs"
}

func isEgressCap(capName string) bool {
	c := strings.ToLower(strings.TrimSpace(capName))
	return c == "egress" || c == "network.egress" || strings.HasPrefix(c, "egress.")
}

// workflowTaskEnvelope is the wire payload inside a signed run_workflow_task command.
type workflowTaskEnvelope struct {
	TenantID        string                       `json:"tenant_id"`
	RequestedEgress string                       `json:"requested_egress,omitempty"`
	Model           string                       `json:"model,omitempty"`
	Prompt          string                       `json:"prompt,omitempty"`
	ArtifactName    string                       `json:"artifact_name"`
	Origin          string                       `json:"origin,omitempty"`
	Lease           workflowcontract.WorkerLease `json:"lease"`
	Task            workflowcontract.Task        `json:"task"`
}

// workflowTracker keeps active cancellable workflow tasks and bounded seen lease IDs (FIFO, never cleared).
type workflowTracker struct {
	mu      sync.Mutex
	active  map[string]context.CancelFunc
	seenSet map[string]bool
	seenQ   []string
	nowFn   func() time.Time
}

func newWorkflowTracker() *workflowTracker {
	return &workflowTracker{
		active:  make(map[string]context.CancelFunc),
		seenSet: make(map[string]bool),
		nowFn:   time.Now,
	}
}

func (wt *workflowTracker) now() time.Time {
	if wt != nil && wt.nowFn != nil {
		return wt.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (wt *workflowTracker) claimLease(leaseID string, cancel context.CancelFunc) bool {
	wt.mu.Lock()
	defer wt.mu.Unlock()
	if wt.seenSet[leaseID] {
		return false
	}
	if len(wt.seenQ) >= maxSeenWorkflowLeases {
		oldest := wt.seenQ[0]
		wt.seenQ = wt.seenQ[1:]
		delete(wt.seenSet, oldest)
	}
	wt.seenSet[leaseID] = true
	wt.seenQ = append(wt.seenQ, leaseID)
	wt.active[leaseID] = cancel
	return true
}

func (wt *workflowTracker) clearActive(leaseID string) {
	wt.mu.Lock()
	delete(wt.active, leaseID)
	wt.mu.Unlock()
}

func (wt *workflowTracker) cancel(leaseID string) bool {
	wt.mu.Lock()
	fn, ok := wt.active[leaseID]
	wt.mu.Unlock()
	if ok && fn != nil {
		fn()
		return true
	}
	return false
}

func safeWorkflowArtifactName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "..") ||
		strings.ContainsAny(name, "/\\:\x00") || filepath.Base(name) != name {
		return false
	}
	return wfArtifactRe.MatchString(name)
}

func (n *Node) handleRunWorkflowTask(cid string, body map[string]any) {
	cfg := n.Cfg.WorkflowWorker
	if cfg == nil || !cfg.Enabled {
		n.result(cid, false, "permission_denied", "workflow worker is disabled on this node", nil)
		return
	}
	raw, err := json.Marshal(body)
	if err != nil {
		n.result(cid, false, "invalid_argument", "invalid workflow task payload", nil)
		return
	}
	env, err := workflowcontract.DecodeStrict[workflowTaskEnvelope](raw)
	if err != nil {
		n.result(cid, false, "invalid_argument", "strict workflow envelope decode failed", nil)
		return
	}
	if !wfIDRe.MatchString(env.TenantID) || !safeWorkflowArtifactName(env.ArtifactName) {
		n.result(cid, false, "invalid_argument", "invalid tenant_id or unsafe artifact_name", nil)
		return
	}
	if err := workflowcontract.ValidateLease(env.Lease); err != nil {
		n.result(cid, false, "invalid_argument", "invalid worker lease", nil)
		return
	}
	if !wfIDRe.MatchString(env.Task.TaskID) || env.Task.TaskID != env.Lease.TaskID {
		n.result(cid, false, "invalid_argument", "task_id mismatch with worker lease", nil)
		return
	}
	if n.Ident != nil && env.Lease.WorkerID != n.Ident.PeerID {
		n.result(cid, false, "permission_denied", "lease worker_id does not match node identity", nil)
		return
	}
	now := n.wf.now()
	expiresAt, err := time.Parse(time.RFC3339Nano, env.Lease.ExpiresAt)
	if err != nil || !expiresAt.After(now) {
		n.result(cid, false, "permission_denied", "workflow task lease expired", nil)
		return
	}
	// Enforce no arbitrary shell execution (CWE-284, WFR-8).
	if strings.EqualFold(env.Task.Kind, "shell") || strings.EqualFold(env.Task.SideEffectClass, "destructive") {
		n.result(cid, false, "permission_denied", "worker policy denies shell or destructive execution", nil)
		return
	}
	for _, capName := range env.Lease.CapabilityGrants {
		if isForbiddenShellCap(capName) {
			n.result(cid, false, "permission_denied", "worker policy denies shell capability", nil)
			return
		}
		if isEgressCap(capName) && !cfg.AllowEgress {
			n.result(cid, false, "permission_denied", "worker policy denies network egress", nil)
			return
		}
	}
	if env.RequestedEgress != "" && env.RequestedEgress != "none" && !cfg.AllowEgress {
		n.result(cid, false, "permission_denied", "worker policy denies requested network egress", nil)
		return
	}
	for _, reqCap := range env.Task.RequiredCapabilities {
		if isForbiddenShellCap(reqCap) {
			n.result(cid, false, "permission_denied", "worker policy denies required shell capability", nil)
			return
		}
		if isEgressCap(reqCap) && !cfg.AllowEgress {
			n.result(cid, false, "permission_denied", "worker policy denies network egress capability", nil)
			return
		}
		if !slices.Contains(env.Lease.CapabilityGrants, reqCap) {
			n.result(cid, false, "permission_denied", fmt.Sprintf("required capability %q not granted by lease", reqCap), nil)
			return
		}
		if !slices.Contains(cfg.AllowedCapabilities, reqCap) {
			n.result(cid, false, "permission_denied", fmt.Sprintf("required capability %q not allowed by worker policy", reqCap), nil)
			return
		}
	}
	// Enforce input artifacts and local ceiling bounds.
	var totalInputBytes int64
	for _, inArt := range env.Task.InputArtifacts {
		if err := workflowcontract.ValidateArtifact(inArt); err != nil {
			n.result(cid, false, "invalid_argument", "invalid input artifact metadata", nil)
			return
		}
		totalInputBytes += inArt.SizeBytes
		if totalInputBytes > cfg.MaxArtifactBytes {
			n.result(cid, false, "resource_exhausted", "input artifacts exceed worker max_artifact_bytes", nil)
			return
		}
	}
	wallMS := cfg.MaxWallMS
	for _, candidate := range []*int64{env.Task.TimeoutMS, env.Task.Budget.MaxWallTimeMS} {
		if candidate != nil {
			if *candidate <= 0 || *candidate > cfg.MaxWallMS {
				n.result(cid, false, "resource_exhausted", "requested wall time exceeds worker max_wall_ms", nil)
				return
			}
			if *candidate < wallMS {
				wallMS = *candidate
			}
		}
	}
	if env.Lease.Budget != nil && env.Lease.Budget.MaxWallTimeMS != nil {
		if *env.Lease.Budget.MaxWallTimeMS <= 0 || *env.Lease.Budget.MaxWallTimeMS > cfg.MaxWallMS {
			n.result(cid, false, "resource_exhausted", "lease wall time exceeds worker max_wall_ms", nil)
			return
		}
		if *env.Lease.Budget.MaxWallTimeMS < wallMS {
			wallMS = *env.Lease.Budget.MaxWallTimeMS
		}
	}
	maxTokens := cfg.MaxTokens
	if env.Task.Budget.MaxOutputTokens != nil {
		if *env.Task.Budget.MaxOutputTokens <= 0 || *env.Task.Budget.MaxOutputTokens > int64(cfg.MaxTokens) {
			n.result(cid, false, "resource_exhausted", "requested output tokens exceed worker max_tokens", nil)
			return
		}
		maxTokens = int(*env.Task.Budget.MaxOutputTokens)
	}
	if env.Lease.Budget != nil && env.Lease.Budget.MaxOutputTokens != nil {
		if *env.Lease.Budget.MaxOutputTokens <= 0 || *env.Lease.Budget.MaxOutputTokens > int64(cfg.MaxTokens) {
			n.result(cid, false, "resource_exhausted", "lease output tokens exceed worker max_tokens", nil)
			return
		}
		if int(*env.Lease.Budget.MaxOutputTokens) < maxTokens {
			maxTokens = int(*env.Lease.Budget.MaxOutputTokens)
		}
	}
	if env.Task.Budget.MaxArtifactBytes != nil && (*env.Task.Budget.MaxArtifactBytes <= 0 || *env.Task.Budget.MaxArtifactBytes > cfg.MaxArtifactBytes) {
		n.result(cid, false, "resource_exhausted", "requested artifact budget exceeds worker max_artifact_bytes", nil)
		return
	}
	// A step names a model and a prompt, or neither (then it only seals its own identifiers). One without the other used
	// to run nothing and still be reported as completed.
	if (env.Model == "") != (env.Prompt == "") {
		n.result(cid, false, "invalid_argument", "model and prompt must be given together", nil)
		return
	}
	if env.Model != "" {
		if !n.servesModels() {
			n.result(cid, false, "permission_denied", "tools-only node refuses model inference task", nil)
			return
		}
		if len(cfg.AllowedModels) > 0 && !slices.Contains(cfg.AllowedModels, env.Model) {
			n.result(cid, false, "permission_denied", "model is not allowed by worker workflow policy", nil)
			return
		}
		// SECURITY: the owner's own rules for runs hold for a workflow step too (CWE-863, NIST AC-3).
		if code, msg := n.authorizeWorkflowModel(env.Model, env.Origin); code != "" {
			n.result(cid, false, code, msg, nil)
			return
		}
	}

	leaseRemaining := expiresAt.Sub(now)
	runDur := time.Duration(wallMS) * time.Millisecond
	if leaseRemaining < runDur {
		runDur = leaseRemaining
	}
	// SECURITY: a step takes one of the node's slots like any run, so steps cannot pass the owner's limit on jobs at the
	// same time (CWE-770, NIST SC-5). Taken before the lease is claimed: a refused step may be sent again.
	free, code := n.admitWorkflowModel(env)
	if code != "" {
		n.result(cid, false, code, "busy", nil)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), runDur)
	if !n.wf.claimLease(env.Lease.LeaseID, cancel) {
		cancel()
		free()
		n.result(cid, false, "permission_denied", "replayed workflow lease", nil)
		return
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer free()
		defer cancel()
		defer n.wf.clearActive(env.Lease.LeaseID)
		n.executeWorkflowTask(ctx, cid, env, maxTokens, cfg.MaxArtifactBytes)
	}()
}

// authorizeWorkflowModel applies the node's policy for ordinary runs to the model of a workflow step: mode, origin,
// allowed models, loaded models and load limits (Authorize, policy.go). name is the model's name; origin as in
// run_inference ("" counts as public). It returns "" or the result's error code and a fixed text.
// SECURITY: load readings and the list of loaded models are the node's own, never the gateway's (CWE-807).
func (n *Node) authorizeWorkflowModel(name, origin string) (code, msg string) {
	pol, _ := n.policy(nil)
	digest := ""
	var ld []string
	for _, m := range n.loaded() {
		ld = append(ld, m.Digest)
		if m.Name == name {
			digest = m.Digest
		}
	}
	u, t, _, live := n.liveGPUs()
	ramPct, ramAvail := ramStatus(int64(n.HW.RAMGB * gb))
	verdict := Authorize(pol, PRequest{GatewayID: n.Cfg.GatewayID, Op: "RUN_INFERENCE", ModelDigest: digest, Origin: origin},
		PState{Loaded: ld, GPUUtilPct: u, CPUUtilPct: cpuUtilPct(), TempC: t, RAMUtilPct: ramPct, MemFreeBytes: memFreeBytes(ramAvail, int64(n.HW.RAMGB*gb), live)})
	switch verdict {
	case "ok":
		return "", ""
	case "overloaded":
		return "resource_exhausted", verdict
	}
	return "permission_denied", verdict
}

// admitWorkflowModel takes one slot of the node for a step with a model and returns the function that gives it back
// (safe to call once). A step without a model needs none. code is "" or the refusal, as for run_inference.
func (n *Node) admitWorkflowModel(env workflowTaskEnvelope) (free func(), code string) {
	if env.Model == "" {
		return func() {}, ""
	}
	if n.stopping() {
		return nil, "unavailable" // NODE-SPEC 11: no work starts once shutdown has begun
	}
	// SECURITY: the key carries this session's upstream and a prefix of its own, so a step never shares or ends the slot
	// of another gateway's job or of an ordinary job (ADR-039 M1b, NIST AC-4).
	key, ok := execKey(n.Upstream(), "wf_"+env.Lease.LeaseID)
	if !ok {
		return nil, "invalid_argument"
	}
	if !n.slots.acquire(env.Model) {
		return nil, "resource_exhausted"
	}
	if code := n.Exec.AdmitFrom(n.Upstream(), key); code != "" {
		n.slots.release(env.Model)
		return nil, code
	}
	return func() { n.Exec.Release(key); n.slots.release(env.Model) }, ""
}

func (n *Node) executeWorkflowTask(ctx context.Context, cid string, env workflowTaskEnvelope, maxTokens int, maxArtBytes int64) {
	startedAt := n.wf.now()
	n.emitWorkflowEvent(env, "task.started", 1, map[string]any{"status": "running", "task_id": env.Task.TaskID})

	var outBuf strings.Builder
	tokensUsed := 0
	tooBig := false // the answer passed max_artifact_bytes: the step fails, a cut answer is never sealed as complete
	if env.Model != "" && env.Prompt != "" {
		cmdMap := map[string]any{
			"prompt":  env.Prompt,
			"options": map[string]any{"max_tokens": maxTokens},
		}
		err := n.Ol.StreamCtx(ctx, env.Model, cmdMap, maxTokens, func(chunk map[string]any) bool {
			if ctx.Err() != nil {
				return false
			}
			if tok := str(chunk, "response"); tok != "" {
				if int64(outBuf.Len()+len(tok)) > maxArtBytes {
					tooBig = true
					return false
				}
				outBuf.WriteString(tok)
				tokensUsed++
			}
			if msg := sub(chunk, "message"); msg != nil {
				if tok := str(msg, "content"); tok != "" {
					if int64(outBuf.Len()+len(tok)) > maxArtBytes {
						tooBig = true
						return false
					}
					outBuf.WriteString(tok)
					tokensUsed++
				}
			}
			// The backend's own count, when it is a whole number within the budget; a piece can hold several tokens.
			if v, ok := chunk["eval_count"].(float64); ok && v == math.Trunc(v) && v >= 0 && v <= float64(maxTokens) {
				tokensUsed = int(v)
			}
			return true
		})
		if tooBig {
			n.emitWorkflowEvent(env, "task.failed", 2, map[string]any{"error": "artifact_too_large"})
			n.result(cid, false, "resource_exhausted", "workflow output exceeds max_artifact_bytes", nil)
			return
		}
		if ctx.Err() != nil {
			n.emitWorkflowEvent(env, "task.cancelled", 2, map[string]any{"reason": ctx.Err().Error()})
			n.result(cid, false, "cancelled", "workflow task cancelled or timed out", nil)
			return
		}
		if err != nil {
			n.emitWorkflowEvent(env, "task.failed", 2, map[string]any{"error": "inference_error"})
			n.result(cid, false, "unavailable", "workflow task execution failed", nil)
			return
		}
	} else {
		payload, _ := json.Marshal(map[string]any{
			"job_id":    env.Lease.JobID,
			"task_id":   env.Task.TaskID,
			"lease_id":  env.Lease.LeaseID,
			"tenant_id": env.TenantID,
			"kind":      env.Task.Kind,
		})
		if int64(len(payload)) > maxArtBytes {
			n.emitWorkflowEvent(env, "task.failed", 2, map[string]any{"error": "artifact_too_large"})
			n.result(cid, false, "resource_exhausted", "workflow output exceeds max_artifact_bytes", nil)
			return
		}
		outBuf.Write(payload)
	}

	if ctx.Err() != nil {
		n.emitWorkflowEvent(env, "task.cancelled", 2, map[string]any{"reason": "cancelled"})
		n.result(cid, false, "cancelled", "workflow task cancelled", nil)
		return
	}

	outBytes := []byte(outBuf.String())
	if int64(len(outBytes)) > maxArtBytes {
		n.emitWorkflowEvent(env, "task.failed", 2, map[string]any{"error": "artifact_too_large"})
		n.result(cid, false, "resource_exhausted", "workflow output exceeds max_artifact_bytes", nil)
		return
	}
	sum := sha256.Sum256(outBytes)
	digest := hex.EncodeToString(sum[:])
	elapsedMS := n.wf.now().Sub(startedAt).Milliseconds()
	if elapsedMS < 0 {
		elapsedMS = 0
	}

	artRef := workflowcontract.ArtifactRef{
		ArtifactID:     "art-" + digest[:16],
		Digest:         "sha256:" + digest,
		MediaType:      "application/json",
		SizeBytes:      int64(len(outBytes)),
		Classification: "internal",
		Filename:       env.ArtifactName,
	}
	if err := workflowcontract.ValidateArtifact(artRef); err != nil {
		n.emitWorkflowEvent(env, "task.failed", 2, map[string]any{"error": "invalid_artifact"})
		n.result(cid, false, "internal", "failed artifact validation", nil)
		return
	}

	n.emitWorkflowEvent(env, "task.completed", 2, map[string]any{
		"artifact_name": env.ArtifactName,
		"output_sha256": digest,
		"tokens_used":   tokensUsed,
		"elapsed_ms":    elapsedMS,
	})
	n.result(cid, true, "", "", map[string]any{
		"workflow_receipt": map[string]any{
			"tenant_id":     env.TenantID,
			"job_id":        env.Lease.JobID,
			"task_id":       env.Task.TaskID,
			"lease_id":      env.Lease.LeaseID,
			"worker_id":     env.Lease.WorkerID,
			"artifact_name": env.ArtifactName,
			"output_sha256": digest,
			"payload_b64":   base64.StdEncoding.EncodeToString(outBytes),
			"tokens_used":   tokensUsed,
			"inference_ms":  elapsedMS,
		},
	})
}

func (n *Node) emitWorkflowEvent(env workflowTaskEnvelope, eventType string, seq int64, payload map[string]any) {
	ev := workflowcontract.Event{
		SchemaVersion: workflowcontract.SchemaVersion,
		EventID:       fmt.Sprintf("evt-%s-%d", env.Lease.LeaseID, seq),
		JobID:         env.Lease.JobID,
		TaskID:        env.Task.TaskID,
		AttemptID:     env.Lease.AttemptID,
		TenantID:      env.TenantID,
		WorkerID:      env.Lease.WorkerID,
		EventType:     eventType,
		Sequence:      seq,
		OccurredAt:    n.wf.now().Format(time.RFC3339),
		Payload:       payload,
	}
	if err := workflowcontract.ValidateEvent(ev); err != nil {
		return
	}
	n.postEvent(env.Lease.JobID, map[string]any{
		"type":      "workflow_event",
		"event":     ev,
		"event_id":  ev.EventID,
		"seq":       seq,
		"task_id":   env.Task.TaskID,
		"lease_id":  env.Lease.LeaseID,
		"tenant_id": env.TenantID,
	})
}

func (n *Node) handleCancelWorkflowTask(cid string, body map[string]any) {
	leaseID := str(body, "lease_id")
	if leaseID == "" || !wfIDRe.MatchString(leaseID) {
		n.result(cid, false, "invalid_argument", "valid lease_id required", nil)
		return
	}
	cancelled := n.wf.cancel(leaseID)
	n.result(cid, true, "", "", map[string]any{"cancelled": cancelled})
}
