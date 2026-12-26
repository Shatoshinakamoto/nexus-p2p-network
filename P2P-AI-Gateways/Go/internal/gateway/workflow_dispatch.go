// workflow_dispatch.go -- WFR-8 HTTP control-plane routes bridging Nexus Engine workflow-v1
// task leases onto attached P2P workers (`run_workflow_task` / `cancel_workflow_task`).
//
// Routes (opt-in behind GATEWAY_WORKFLOW_DISPATCH=on, default off -> 404):
//
//	POST /v1/workflows/dispatch
//	GET  /v1/workflows/dispatch/{id}
//	POST /v1/workflows/dispatch/{id}/cancel
//
// Security controls (NIST AC-3, AC-6, AU-9, CM-7, SI-10; CWE-20, CWE-284, CWE-345, CWE-639, CWE-770):
//   - Strict JSON decoding via nexusworkflow.DecodeStrict (rejects unknown fields, duplicate keys, nulls).
//   - Tenant isolation: non-admin callers must bind `tenant_id` to their authenticated API key ID;
//     records are readable/cancellable only by their creator key or an admin (other keys see 404).
//   - Validates leases with both nexusworkflow.ValidateLease and worker-policy ValidateWorkflowLease.
//   - Refuses arbitrary shell execution and unapproved egress; verifies returned SHA-256 receipts via
//     SealWorkflowReceipt before marking a task completed.
//   - Bounded in-memory dispatch store (max 512 entries, evicts oldest finished entry first).
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/nexusworkflow"
)

const (
	workflowFeature         = "workflow_v1"
	maxWorkflowDispatches   = 512
	defaultDispatchWallMS   = int64(30_000)
	maxDispatchArtifactSize = 2 << 20
)

var (
	wfDispatchIDRe = regexp.MustCompile(`^wd_[0-9a-f]{24}$`)
	wfIdentRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

type workflowDispatchRequest struct {
	TenantID        string             `json:"tenant_id"`
	JobID           string             `json:"job_id"`
	Task            nexusworkflow.Task `json:"task"`
	WorkerID        string             `json:"worker_id,omitempty"`
	Model           string             `json:"model,omitempty"`
	Prompt          string             `json:"prompt,omitempty"`
	RequestedEgress string             `json:"requested_egress,omitempty"`
	ArtifactName    string             `json:"artifact_name"`
	PolicySnapshot  string             `json:"policy_snapshot_id"`
	Capabilities    []string           `json:"capability_grants"`
	AttemptID       string             `json:"attempt_id,omitempty"`
	TTLSec          int                `json:"ttl_s,omitempty"`
}

type workflowDispatchRecord struct {
	ID         string                   `json:"id"`
	OwnerKey   string                   `json:"-"`
	TenantID   string                   `json:"tenant_id"`
	JobID      string                   `json:"job_id"`
	TaskID     string                   `json:"task_id"`
	LeaseID    string                   `json:"lease_id"`
	WorkerID   string                   `json:"worker_id"`
	Status     string                   `json:"status"`
	ErrorCode  string                   `json:"error_code,omitempty"`
	Receipt    *WorkflowArtifactReceipt `json:"receipt,omitempty"`
	CreatedAt  string                   `json:"created_at"`
	UpdatedAt  string                   `json:"updated_at"`
	cancelFn   context.CancelFunc
	finishedAt time.Time
}

type workflowDispatchBook struct {
	mu      sync.Mutex
	records map[string]*workflowDispatchRecord
	order   []string
}

var wfDispatches = &workflowDispatchBook{records: map[string]*workflowDispatchRecord{}}

func (b *workflowDispatchBook) putLocked(rec *workflowDispatchRecord) {
	if len(b.order) >= maxWorkflowDispatches {
		evictIdx := -1
		for i, id := range b.order {
			r := b.records[id]
			if r != nil && (r.Status == "completed" || r.Status == "failed" || r.Status == "cancelled") {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			evictIdx = 0
		}
		oldID := b.order[evictIdx]
		b.order = append(b.order[:evictIdx], b.order[evictIdx+1:]...)
		delete(b.records, oldID)
	}
	b.records[rec.ID] = rec
	b.order = append(b.order, rec.ID)
}

func (g *Gateway) workflowDispatchOn() bool {
	return g.Cfg.Fabric.WorkflowDispatch == "on" && g.attach != nil
}

func (g *Gateway) handleWorkflowDispatch(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.workflowDispatchOn() {
		return newErr(404, "workflow dispatch is off on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if k.Role != "user" && k.Role != "admin" {
		return newErr(403, "a user key is required", "forbidden")
	}
	p := r.URL.Path
	if p == "/v1/workflows/dispatch" {
		if r.Method != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		if e := g.enforce(k); e != nil {
			return e
		}
		return g.createWorkflowDispatch(w, r, k)
	}
	rest := strings.TrimPrefix(p, "/v1/workflows/dispatch/")
	isCancel := strings.HasSuffix(rest, "/cancel")
	id := rest
	if isCancel {
		id = strings.TrimSuffix(rest, "/cancel")
	}
	if !wfDispatchIDRe.MatchString(id) {
		return newErr(404, "not found", "not_found")
	}
	wfDispatches.mu.Lock()
	rec := wfDispatches.records[id]
	if rec == nil || (rec.OwnerKey != k.ID && k.Role != "admin") {
		wfDispatches.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	if !isCancel {
		if r.Method != http.MethodGet {
			wfDispatches.mu.Unlock()
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		snap := *rec
		wfDispatches.mu.Unlock()
		return ok(w, Map{"dispatch": snap})
	}
	if r.Method != http.MethodPost {
		wfDispatches.mu.Unlock()
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	if rec.Status == "completed" || rec.Status == "failed" || rec.Status == "cancelled" {
		snap := *rec
		wfDispatches.mu.Unlock()
		return ok(w, Map{"dispatch": snap})
	}
	rec.Status = "cancelled"
	rec.ErrorCode = "cancelled"
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	rec.finishedAt = time.Now().UTC()
	cancelFn := rec.cancelFn
	peerID, leaseID := rec.WorkerID, rec.LeaseID
	snap := *rec
	wfDispatches.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	g.attach.mu.Lock()
	if pp := g.attach.peers[peerID]; pp != nil {
		_, _, _ = g.attach.enqueueLocked(pp, "cancel_workflow_task", Map{"lease_id": leaseID}, false)
	}
	g.attach.mu.Unlock()
	return ok(w, Map{"dispatch": snap})
}

func (g *Gateway) createWorkflowDispatch(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	r.Body = http.MaxBytesReader(w, r.Body, g.Cfg.MaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newErr(413, "request too large", "too_large")
		}
		return newErr(400, "unreadable body", "invalid_request")
	}
	req, err := nexusworkflow.DecodeStrict[workflowDispatchRequest](raw)
	if err != nil {
		return newErr(400, "invalid workflow dispatch payload", "invalid_request")
	}
	if !wfIdentRe.MatchString(req.TenantID) || !wfIdentRe.MatchString(req.JobID) ||
		!wfIdentRe.MatchString(req.Task.TaskID) || !wfIdentRe.MatchString(req.PolicySnapshot) {
		return newErr(400, "invalid tenant_id, job_id, task_id, or policy_snapshot_id", "invalid_request")
	}
	// SECURITY: bind tenant identity to caller API key unless caller holds admin role (CWE-639).
	if k.Role != "admin" && req.TenantID != k.ID {
		return newErr(403, "tenant_id does not match caller principal", "forbidden")
	}
	if strings.EqualFold(req.Task.Kind, "shell") || strings.EqualFold(req.Task.SideEffectClass, "destructive") {
		return newErr(403, "shell or destructive workflow tasks are forbidden", "permission_denied")
	}
	if err := nexusworkflow.ValidateBudget(req.Task.Budget); err != nil {
		return newErr(400, "invalid task budget", "invalid_request")
	}
	// A step names a model and a prompt, or neither. One without the other would run nothing and still be paid for.
	if (req.Model == "") != (req.Prompt == "") {
		return newErr(400, "model and prompt must be given together", "invalid_request")
	}
	ttl := req.TTLSec
	if ttl == 0 {
		ttl = 60
	}
	if ttl < 5 || ttl > 3600 {
		return newErr(400, "ttl_s must be 5..3600", "invalid_request")
	}
	// SECURITY: the same rules as for a chat: the header can only ask for more than the key's own level (NIST AC-4,
	// CWE-863), and the key's list of models and licence rule hold for the model of a step (CWE-639).
	need, e := g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	if req.Model != "" {
		if !k.MayUse(req.Model) {
			return errModelNotFound()
		}
		c := &Canon{Model: req.Model}
		if e := g.applyRequestLicence(r, k, nil, parsedLicencePolicy{}, c); e != nil {
			return e
		}
		if e := g.checkModelLicence(c, req.Model); e != nil {
			return e
		}
	}

	a := g.attach
	a.mu.Lock()
	var best *attachedPeer
	offline := a.offlineAfter()
	for _, p := range a.peers {
		if p.node == nil || !a.approved(p.peerID) || a.now().Sub(p.lastSeen) > offline ||
			!p.node.Trust().Meets(need) || !nodeFeature(p.caps["features"], workflowFeature) {
			continue
		}
		if req.WorkerID != "" && p.peerID != req.WorkerID {
			continue
		}
		if best == nil || p.active < best.active || (p.active == best.active && p.peerID < best.peerID) {
			best = p
		}
	}
	if best == nil {
		a.mu.Unlock()
		return newErr(503, "no approved workflow_v1 worker is online", "no_capacity")
	}
	peerID := best.peerID
	peerCapsModels := stringsSliceFromAny(best.caps["models"])
	a.mu.Unlock()

	maxTokens := 8192
	reqTokens := maxTokens
	if req.Task.Budget.MaxOutputTokens != nil {
		reqTokens = int(*req.Task.Budget.MaxOutputTokens)
	}
	wallMS := defaultDispatchWallMS
	if req.Task.Budget.MaxWallTimeMS != nil {
		wallMS = *req.Task.Budget.MaxWallTimeMS
	} else if req.Task.TimeoutMS != nil {
		wallMS = *req.Task.TimeoutMS
	}
	reqEgress := req.RequestedEgress != "" && req.RequestedEgress != "none"

	modelName := req.Model
	if modelName == "" {
		modelName = "workflow-noop"
		peerCapsModels = append(peerCapsModels, "workflow-noop")
	} else if !slices.Contains(peerCapsModels, modelName) {
		peerCapsModels = append(peerCapsModels, modelName)
	}

	workerPolicy := WorkflowWorkerPolicy{
		WorkerID:      peerID,
		AllowedModels: peerCapsModels,
		MaxTokens:     65536,
		MaxWallMS:     int64(ttl) * 1000,
		AllowEgress:   false,
		AllowShell:    false,
	}
	now := time.Now().UTC()
	leaseID := "wl_" + randHex(12)
	attemptID := req.AttemptID
	if attemptID == "" {
		attemptID = "att-1"
	}
	wfLease := WorkflowTaskLease{
		TenantID:         req.TenantID,
		JobID:            req.JobID,
		TaskID:           req.Task.TaskID,
		AttemptID:        attemptID,
		LeaseID:          leaseID,
		Model:            modelName,
		RequestedTokens:  reqTokens,
		RequestedWallMS:  wallMS,
		RequiresEgress:   reqEgress,
		RequiresShell:    false,
		LeaseExpiresAtMS: now.Add(time.Duration(ttl) * time.Second).UnixMilli(),
	}
	if err := ValidateWorkflowLease(workerPolicy, wfLease, now.UnixMilli()); err != nil {
		return newErr(403, err.Error(), "permission_denied")
	}

	contractLease := nexusworkflow.WorkerLease{
		LeaseID:          leaseID,
		JobID:            req.JobID,
		TaskID:           req.Task.TaskID,
		WorkerID:         peerID,
		IssuedAt:         now.Format(time.RFC3339),
		ExpiresAt:        now.Add(time.Duration(ttl) * time.Second).Format(time.RFC3339),
		CapabilityGrants: req.Capabilities,
		PolicySnapshotID: req.PolicySnapshot,
		AttemptID:        attemptID,
		Budget:           &req.Task.Budget,
	}
	if contractLease.CapabilityGrants == nil {
		contractLease.CapabilityGrants = []string{}
	}
	if err := nexusworkflow.ValidateLease(contractLease); err != nil {
		return newErr(400, err.Error(), "invalid_request")
	}
	// Pre-flight seal check rejects traversal artifact filenames before dispatching to the worker.
	if _, err := SealWorkflowReceipt(workerPolicy, wfLease, req.ArtifactName, nil, 0, 0); err != nil {
		return newErr(400, err.Error(), "invalid_request")
	}
	for _, capName := range req.Task.RequiredCapabilities {
		if !slices.Contains(contractLease.CapabilityGrants, capName) {
			return newErr(403, "task requires ungranted capability", "permission_denied")
		}
	}

	cmdPayload := Map{
		"tenant_id":        req.TenantID,
		"requested_egress": req.RequestedEgress,
		"origin":           "public", // as for a chat: a node whose owner takes no public work refuses the step
		"model":            req.Model,
		"prompt":           req.Prompt,
		"artifact_name":    req.ArtifactName,
		"lease":            contractLease,
		"task":             req.Task,
	}

	a.mu.Lock()
	peer := a.peers[peerID]
	if peer == nil {
		a.mu.Unlock()
		return newErr(503, "worker disconnected before dispatch", "no_capacity")
	}
	cid, resCh, queued := a.enqueueLocked(peer, "run_workflow_task", cmdPayload, true)
	a.mu.Unlock()
	if !queued {
		return newErr(503, "worker command queue is full", "busy")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wallMS)*time.Millisecond+5*time.Second)
	rec := &workflowDispatchRecord{
		ID:        "wd_" + randHex(12),
		OwnerKey:  k.ID,
		TenantID:  req.TenantID,
		JobID:     req.JobID,
		TaskID:    req.Task.TaskID,
		LeaseID:   leaseID,
		WorkerID:  peerID,
		Status:    "dispatched",
		CreatedAt: now.Format(time.RFC3339),
		UpdatedAt: now.Format(time.RFC3339),
		cancelFn:  cancel,
	}
	wfDispatches.mu.Lock()
	wfDispatches.putLocked(rec)
	snap := *rec
	wfDispatches.mu.Unlock()

	go g.awaitWorkflowResult(ctx, cancel, k.ID, req.Model, rec.ID, peerID, cid, resCh, workerPolicy, wfLease, req.ArtifactName)

	send(w, http.StatusAccepted, Map{"dispatch": snap}, nil)
	return nil
}

func (g *Gateway) awaitWorkflowResult(ctx context.Context, cancel context.CancelFunc, keyID, model, dispatchID, peerID, cid string, resCh chan Map, policy WorkflowWorkerPolicy, lease WorkflowTaskLease, artName string) {
	defer cancel()
	defer g.attach.finish(peerID, "", cid, true)

	finish := func(status, code string, rcpt *WorkflowArtifactReceipt) {
		now := time.Now().UTC()
		wfDispatches.mu.Lock()
		if rec := wfDispatches.records[dispatchID]; rec != nil && rec.Status == "dispatched" {
			rec.Status = status
			rec.ErrorCode = code
			rec.Receipt = rcpt
			rec.UpdatedAt = now.Format(time.RFC3339)
			rec.finishedAt = now
		}
		wfDispatches.mu.Unlock()
	}

	select {
	case <-ctx.Done():
		finish("cancelled", "cancelled", nil)
	case res := <-resCh:
		okFlag, _ := res["ok"].(bool)
		if !okFlag {
			code := "worker_failed"
			if e, _ := res["error"].(Map); e != nil {
				if c, _ := e["code"].(string); c != "" && len(c) <= 64 {
					code = c
				}
			}
			finish("failed", code, nil)
			return
		}
		rawRcpt, _ := res["workflow_receipt"].(Map)
		if rawRcpt == nil {
			finish("failed", "missing_receipt", nil)
			return
		}
		b64, _ := rawRcpt["payload_b64"].(string)
		wantHex, _ := rawRcpt["output_sha256"].(string)
		payload, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(payload) > maxDispatchArtifactSize {
			finish("failed", "invalid_artifact_payload", nil)
			return
		}
		sum := sha256.Sum256(payload)
		actualHex := hex.EncodeToString(sum[:])
		if wantHex == "" || !SafeEqual(strings.ToLower(wantHex), actualHex) {
			finish("failed", "artifact_digest_mismatch", nil)
			return
		}
		tokensF, _ := rawRcpt["tokens_used"].(float64)
		msF, _ := rawRcpt["inference_ms"].(float64)
		rcpt, err := SealWorkflowReceipt(policy, lease, artName, payload, int(tokensF), int64(msF))
		if err != nil {
			finish("failed", "receipt_verification_failed", nil)
			return
		}
		if model != "" {
			// SECURITY: the output tokens count toward the key's monthly cap like those of a chat (CWE-770, OWASP API4).
			// The node's number is bounded: SealWorkflowReceipt refused more than the step was allowed (CWE-345).
			g.Keys.RecordModel(keyID, model, 0, rcpt.TokensUsed)
		}
		finish("completed", "", &rcpt)
	}
}

func stringsSliceFromAny(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
