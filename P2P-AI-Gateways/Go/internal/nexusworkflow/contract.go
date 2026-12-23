// Package nexusworkflow validates the NEXUS workflow-v1 wire contract at the
// P2P trust boundary. It is deliberately a validator, not a scheduler or an
// authorization source: callers must bind tenant/owner/policy fields to the
// authenticated gateway identity and workers must still enforce local policy.
package nexusworkflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"time"
)

const (
	SchemaVersion = "1.0"
	maxTasks      = 1024
	maxArtifacts  = 256
	maxCaps       = 64
	maxJSONDepth  = 64
	maxWallTimeMS = int64(24 * time.Hour / time.Millisecond)
)

var (
	idPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	capabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	digestPattern     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	metadataKey       = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

type ResourceBudget struct {
	DeadlineAt        string   `json:"deadline_at,omitempty"`
	MaxWallTimeMS     *int64   `json:"max_wall_time_ms,omitempty"`
	MaxCPUMillis      *int64   `json:"max_cpu_millis,omitempty"`
	MaxMemoryBytes    *int64   `json:"max_memory_bytes,omitempty"`
	MaxVRAMBytes      *int64   `json:"max_vram_bytes,omitempty"`
	MaxNetworkBytes   *int64   `json:"max_network_bytes,omitempty"`
	MaxArtifactBytes  *int64   `json:"max_artifact_bytes,omitempty"`
	MaxInputTokens    *int64   `json:"max_input_tokens,omitempty"`
	MaxOutputTokens   *int64   `json:"max_output_tokens,omitempty"`
	MaxCostMicrounits *int64  `json:"max_cost_microunits,omitempty"`
}

type ArtifactRef struct {
	ArtifactID     string  `json:"artifact_id"`
	Digest         string  `json:"digest"`
	MediaType      string  `json:"media_type"`
	SizeBytes      int64    `json:"size_bytes"`
	Classification string  `json:"classification"`
	Filename       string  `json:"filename,omitempty"`
	CreatedAt      string  `json:"created_at,omitempty"`
	ProvenanceID   string  `json:"provenance_id,omitempty"`
}

type Task struct {
	TaskID               string                 `json:"task_id"`
	Kind                 string                 `json:"kind"`
	Description          string                 `json:"description,omitempty"`
	InputArtifacts       []ArtifactRef   `json:"input_artifacts"`
	OutputArtifacts      []ArtifactRef   `json:"output_artifacts,omitempty"`
	RequiredCapabilities []string            `json:"required_capabilities"`
	DependsOn            []string             `json:"depends_on"`
	Budget               ResourceBudget  `json:"budget"`
	TimeoutMS            *int64                 `json:"timeout_ms,omitempty"`
	RetryPolicy          string                 `json:"retry_policy,omitempty"`
	SideEffectClass      string                 `json:"side_effect_class,omitempty"`
}

type Job struct {
	SchemaVersion    string                  `json:"schema_version"`
	JobID            string                  `json:"job_id"`
	TenantID         string                  `json:"tenant_id"`
	OwnerID          string                  `json:"owner_id"`
	ProjectID        string                  `json:"project_id"`
	CreatedAt        string                  `json:"created_at"`
	CorrelationID    string                  `json:"correlation_id,omitempty"`
	PolicySnapshotID string                  `json:"policy_snapshot_id"`
	RequestedEgress  string                  `json:"requested_egress"`
	Budget           ResourceBudget  `json:"budget"`
	Tasks            []Task                  `json:"tasks"`
	InputArtifacts   []ArtifactRef    `json:"input_artifacts,omitempty"`
	Metadata         map[string]any  `json:"metadata,omitempty"`
}

type Event struct {
	SchemaVersion string                  `json:"schema_version"`
	EventID       string                  `json:"event_id"`
	JobID         string                  `json:"job_id"`
	TaskID        string                  `json:"task_id,omitempty"`
	AttemptID     string                  `json:"attempt_id,omitempty"`
	TenantID      string                  `json:"tenant_id,omitempty"`
	ActorID       string                  `json:"actor_id,omitempty"`
	WorkerID      string                  `json:"worker_id,omitempty"`
	EventType     string                  `json:"event_type"`
	Sequence      int64                    `json:"sequence"`
	OccurredAt    string                  `json:"occurred_at"`
	CorrelationID string                  `json:"correlation_id,omitempty"`
	CausationID   string                  `json:"causation_id,omitempty"`
	Payload       map[string]any  `json:"payload"`
	ArtifactRefs  []ArtifactRef    `json:"artifact_refs,omitempty"`
}

type WorkerLease struct {
	LeaseID          string                   `json:"lease_id"`
	JobID            string                   `json:"job_id"`
	TaskID           string                   `json:"task_id"`
	WorkerID         string                   `json:"worker_id"`
	IssuedAt         string                   `json:"issued_at"`
	ExpiresAt        string                   `json:"expires_at"`
	CapabilityGrants []string               `json:"capability_grants"`
	PolicySnapshotID string                   `json:"policy_snapshot_id"`
	Budget           *ResourceBudget  `json:"budget,omitempty"`
	AttemptID        string                   `json:"attempt_id,omitempty"`
}

type Approval struct {
	ApprovalID      string  `json:"approval_id"`
	JobID           string  `json:"job_id"`
	TaskID          string  `json:"task_id"`
	OperationDigest string  `json:"operation_digest"`
	TargetDigest    string  `json:"target_digest"`
	RequestedBy     string  `json:"requested_by"`
	DecidedBy       string  `json:"decided_by,omitempty"`
	ExpiresAt       string  `json:"expires_at"`
	Status          string  `json:"status"`
	DecisionAt      string  `json:"decision_at,omitempty"`
}

type VerificationCheck struct {
	CheckID  string                `json:"check_id"`
	Status   string                `json:"status"`
	Evidence []ArtifactRef  `json:"evidence,omitempty"`
	Message  string                `json:"message,omitempty"`
}

type VerificationResult struct {
	VerificationID string                             `json:"verification_id"`
	JobID          string                             `json:"job_id"`
	TaskID         string                             `json:"task_id"`
	Status         string                             `json:"status"`
	Checks         []VerificationCheck   `json:"checks"`
	VerifiedAt     string                             `json:"verified_at"`
	VerifierID     string                             `json:"verifier_id,omitempty"`
}

// DecodeStrict rejects unknown fields and trailing JSON values. Do not use
// json.Unmarshal for untrusted workflow envelopes: it silently ignores fields
// added by a newer or hostile sender.
func DecodeStrict[T any](raw []byte) (T, error) {
	var out T
	// encoding/json otherwise accepts duplicate object keys and silently keeps
	// the last value. Reject them before decoding so every consumer sees one
	// unambiguous representation of security-sensitive fields.
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return out, err
	}
	var rawValue any
	if err := json.Unmarshal(raw, &rawValue); err != nil {
		return out, err
	}
	if err := rejectNulls(rawValue, false, ""); err != nil {
		return out, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return out, errors.New("multiple JSON values are not allowed")
		}
		return out, err
	}
	return out, nil
}

// rejectDuplicateJSONKeys rejects duplicate keys at every object depth. Token
// decoding compares decoded key strings, so escaped aliases (for example
// "job\\u005fid" and "job_id") are treated as the same key.
func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanJSONValue(dec, first, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, token json.Token, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting exceeds contract limit")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			value, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONValue(dec, value, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for dec.More() {
			value, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONValue(dec, value, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// rejectNulls mirrors the schema's non-null property types. Null is
// permitted only as a scalar metadata value or inside the free-form event
// payload; the metadata/payload objects themselves must still be objects.
func rejectNulls(value any, allowNull bool, parent string) error {
	return rejectNullsDepth(value, allowNull, parent, 0)
}

func rejectNullsDepth(value any, allowNull bool, parent string, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting exceeds contract limit")
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if child == nil {
				if allowNull {
					continue
				}
				return fmt.Errorf("null is not allowed at %s", key)
			}
			childAllowsNull := allowNull || key == "metadata" || key == "payload"
			if err := rejectNullsDepth(child, childAllowsNull, key, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if child == nil && !allowNull {
				return fmt.Errorf("null array item is not allowed at %s", parent)
			}
			if err := rejectNullsDepth(child, allowNull, parent, depth+1); err != nil {
				return err
			}
		}
	case nil:
		if !allowNull {
			return fmt.Errorf("null is not allowed at %s", parent)
		}
	}
	return nil
}

func ValidateJob(j Job) error {
	if j.SchemaVersion != SchemaVersion {
		return errors.New("unsupported schema_version")
	}
	for name, value := range map[string]string{
		"job_id": j.JobID, "tenant_id": j.TenantID, "owner_id": j.OwnerID,
		"project_id": j.ProjectID, "policy_snapshot_id": j.PolicySnapshotID,
	} {
		if !validID(value) {
			return fmt.Errorf("invalid %s", name)
		}
	}
	if j.CorrelationID != "" && !validID(j.CorrelationID) {
		return errors.New("invalid correlation_id")
	}
	if !validTimestamp(j.CreatedAt) {
		return errors.New("invalid created_at")
	}
	if !oneOf(j.RequestedEgress, "none", "local_network", "approved_hosts", "internet") {
		return errors.New("invalid requested_egress")
	}
	if err := ValidateBudget(j.Budget); err != nil {
		return fmt.Errorf("job budget: %w", err)
	}
	if len(j.Tasks) == 0 || len(j.Tasks) > maxTasks {
		return errors.New("task count outside contract bounds")
	}
	if len(j.InputArtifacts) > maxArtifacts {
		return errors.New("too many input artifacts")
	}
	for _, a := range j.InputArtifacts {
		if err := ValidateArtifact(a); err != nil {
			return fmt.Errorf("job input artifact: %w", err)
		}
	}
	if len(j.Metadata) > 64 {
		return errors.New("too many metadata properties")
	}
	for key, value := range j.Metadata {
		if !metadataKey.MatchString(key) {
			return errors.New("invalid metadata key")
		}
		switch value.(type) {
		case nil, string, bool, float64, json.Number:
		default:
			return errors.New("metadata values must be scalar")
		}
	}

	byID := make(map[string]Task, len(j.Tasks))
	for _, task := range j.Tasks {
		if !validID(task.TaskID) || len(task.Kind) == 0 || len(task.Kind) > 128 {
			return errors.New("invalid task identity or kind")
		}
		if _, exists := byID[task.TaskID]; exists {
			return fmt.Errorf("duplicate task_id %q", task.TaskID)
		}
		if task.InputArtifacts == nil || task.RequiredCapabilities == nil || task.DependsOn == nil { return errors.New("required task arrays must be present") }
		if len(task.Description) > 8000 { return fmt.Errorf("task description too long on task %q", task.TaskID) }
		if len(task.InputArtifacts) > maxArtifacts || len(task.OutputArtifacts) > maxArtifacts {
			return fmt.Errorf("too many artifacts on task %q", task.TaskID)
		}
		for _, a := range append(append([]ArtifactRef{}, task.InputArtifacts...), task.OutputArtifacts...) {
			if err := ValidateArtifact(a); err != nil {
				return fmt.Errorf("task %q artifact: %w", task.TaskID, err)
			}
		}
		if len(task.RequiredCapabilities) > maxCaps {
			return fmt.Errorf("too many capabilities on task %q", task.TaskID)
		}
		seenCaps := map[string]bool{}
		for _, cap := range task.RequiredCapabilities {
			if !capabilityPattern.MatchString(cap) || seenCaps[cap] {
				return fmt.Errorf("invalid or duplicate capability on task %q", task.TaskID)
			}
			seenCaps[cap] = true
		}
		if len(task.DependsOn) > 256 {
			return fmt.Errorf("too many dependencies on task %q", task.TaskID)
		}
		seenDeps := map[string]bool{}
		for _, dep := range task.DependsOn {
			if !validID(dep) || seenDeps[dep] || dep == task.TaskID {
				return fmt.Errorf("invalid dependency on task %q", task.TaskID)
			}
			seenDeps[dep] = true
		}
		if err := ValidateBudget(task.Budget); err != nil {
			return fmt.Errorf("task %q budget: %w", task.TaskID, err)
		}
		if task.TimeoutMS != nil && (*task.TimeoutMS < 1 || *task.TimeoutMS > maxWallTimeMS) {
			return fmt.Errorf("invalid timeout_ms on task %q", task.TaskID)
		}
		if task.RetryPolicy != "" && !oneOf(task.RetryPolicy, "never", "idempotent_only", "explicit_retry") {
			return fmt.Errorf("invalid retry_policy on task %q", task.TaskID)
		}
		if task.SideEffectClass != "" && !oneOf(task.SideEffectClass, "read_only", "write", "destructive", "external_action") {
			return fmt.Errorf("invalid side_effect_class on task %q", task.TaskID)
		}
		byID[task.TaskID] = task
	}
	for _, task := range j.Tasks {
		for _, dep := range task.DependsOn {
			if _, exists := byID[dep]; !exists {
				return fmt.Errorf("task %q references missing dependency %q", task.TaskID, dep)
			}
		}
	}
	if hasDependencyCycle(byID) {
		return errors.New("task dependency graph contains a cycle")
	}
	return nil
}

func ValidateBudget(b ResourceBudget) error {
	if b.DeadlineAt == "" && b.MaxWallTimeMS == nil {
		return errors.New("deadline_at or max_wall_time_ms is required")
	}
	if b.DeadlineAt != "" && !validTimestamp(b.DeadlineAt) {
		return errors.New("invalid deadline_at")
	}
	if b.MaxWallTimeMS != nil && (*b.MaxWallTimeMS < 1 || *b.MaxWallTimeMS > maxWallTimeMS) {
		return errors.New("max_wall_time_ms outside bounds")
	}
	for name, value := range map[string]*int64{
		"max_cpu_millis": b.MaxCPUMillis, "max_memory_bytes": b.MaxMemoryBytes,
		"max_vram_bytes": b.MaxVRAMBytes, "max_network_bytes": b.MaxNetworkBytes,
		"max_artifact_bytes": b.MaxArtifactBytes, "max_input_tokens": b.MaxInputTokens,
		"max_output_tokens": b.MaxOutputTokens, "max_cost_microunits": b.MaxCostMicrounits,
	} {
		if value != nil && *value < 0 {
			if name == "max_cpu_millis" || name == "max_memory_bytes" {
				return fmt.Errorf("%s must be positive", name)
			}
			return fmt.Errorf("%s must be non-negative", name)
		}
		if value != nil && *value == 0 && (name == "max_cpu_millis" || name == "max_memory_bytes") {
			return fmt.Errorf("%s must be positive", name)
		}
	}
	return nil
}

func ValidateArtifact(a ArtifactRef) error {
	if !validID(a.ArtifactID) || !digestPattern.MatchString(a.Digest) ||
		len(a.MediaType) == 0 || len(a.MediaType) > 128 || a.SizeBytes < 0 ||
		!oneOf(a.Classification, "public", "internal", "confidential", "restricted") {
		return errors.New("invalid artifact reference")
	}
	if len(a.Filename) > 255 || (a.ProvenanceID != "" && !validID(a.ProvenanceID)) {
		return errors.New("invalid artifact metadata")
	}
	if a.CreatedAt != "" && !validTimestamp(a.CreatedAt) {
		return errors.New("invalid artifact created_at")
	}
	return nil
}

func ValidateEvent(e Event) error {
	if e.SchemaVersion != SchemaVersion || !validID(e.EventID) || !validID(e.JobID) || e.Payload == nil ||
		!oneOf(e.EventType,
			"job.queued", "job.validating", "job.planning", "job.waiting_for_approval", "job.running",
			"job.verifying", "job.succeeded", "job.failed", "job.rejected", "job.cancelled", "job.expired",
			"task.ready", "task.claimed", "task.started", "task.progress", "task.completed", "task.failed",
			"task.cancelled", "lease.renewed", "lease.expired", "artifact.created", "approval.requested",
			"approval.granted", "approval.denied", "verification.completed") ||
		e.Sequence < 1 || !validTimestamp(e.OccurredAt) || len(e.Payload) > 64 {
		return errors.New("invalid event envelope")
	}
	for _, value := range []string{e.TaskID, e.AttemptID, e.TenantID, e.ActorID, e.WorkerID, e.CorrelationID, e.CausationID} {
		if value != "" && !validID(value) {
			return errors.New("invalid optional event identifier")
		}
	}
	if len(e.ArtifactRefs) > maxArtifacts {
		return errors.New("too many event artifacts")
	}
	for _, a := range e.ArtifactRefs {
		if err := ValidateArtifact(a); err != nil {
			return err
		}
	}
	return nil
}

func ValidateLease(l WorkerLease) error {
	if !validID(l.LeaseID) || !validID(l.JobID) || !validID(l.TaskID) ||
		!validID(l.WorkerID) || !validID(l.PolicySnapshotID) ||
		(l.AttemptID != "" && !validID(l.AttemptID)) ||
		!validTimestamp(l.IssuedAt) || !validTimestamp(l.ExpiresAt) {
		return errors.New("invalid worker lease")
	}
	issued, _ := time.Parse(time.RFC3339Nano, l.IssuedAt)
	expires, _ := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if !expires.After(issued) {
		return errors.New("worker lease expiry must follow issue time")
	}
	if l.CapabilityGrants == nil { return errors.New("capability_grants must be present") }
	if len(l.CapabilityGrants) > maxCaps {
		return errors.New("too many lease capability grants")
	}
	seen := map[string]bool{}
	for _, cap := range l.CapabilityGrants {
		if !capabilityPattern.MatchString(cap) || seen[cap] {
			return errors.New("invalid or duplicate lease capability")
		}
		seen[cap] = true
	}
	if l.Budget != nil {
		if err := ValidateBudget(*l.Budget); err != nil {
			return fmt.Errorf("lease budget: %w", err)
		}
	}
	return nil
}

func ValidateApproval(a Approval) error {
	if !validID(a.ApprovalID) || !validID(a.JobID) || !validID(a.TaskID) ||
		!digestPattern.MatchString(a.OperationDigest) || !digestPattern.MatchString(a.TargetDigest) ||
		!validID(a.RequestedBy) || (a.DecidedBy != "" && !validID(a.DecidedBy)) ||
		!validTimestamp(a.ExpiresAt) ||
		!oneOf(a.Status, "pending", "granted", "denied", "expired", "invalidated") {
		return errors.New("invalid approval envelope")
	}
	if a.DecisionAt != "" && !validTimestamp(a.DecisionAt) {
		return errors.New("invalid approval decision_at")
	}
	return nil
}

func ValidateVerification(v VerificationResult) error {
	if !validID(v.VerificationID) || !validID(v.JobID) || !validID(v.TaskID) ||
		!oneOf(v.Status, "passed", "failed", "partial", "not_run") ||
		!validTimestamp(v.VerifiedAt) || (v.VerifierID != "" && !validID(v.VerifierID)) ||
		v.Checks == nil || len(v.Checks) > 512 {
		return errors.New("invalid verification result")
	}
	for _, check := range v.Checks {
		if !validID(check.CheckID) || !oneOf(check.Status, "passed", "failed", "skipped", "not_run") ||
			len(check.Message) > 2048 || len(check.Evidence) > 64 {
			return errors.New("invalid verification check")
		}
		for _, a := range check.Evidence {
			if err := ValidateArtifact(a); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasDependencyCycle(tasks map[string]Task) bool {
	const (
		unseen = uint8(0)
		active = uint8(1)
		done   = uint8(2)
	)
	state := make(map[string]uint8, len(tasks))
	var visit func(string) bool
	visit = func(id string) bool {
		switch state[id] {
		case active:
			return true
		case done:
			return false
		}
		state[id] = active
		for _, dep := range tasks[id].DependsOn {
			if visit(dep) {
				return true
			}
		}
		state[id] = done
		return false
	}
	for id := range tasks {
		if state[id] == unseen && visit(id) {
			return true
		}
	}
	return false
}

func validID(s string) bool { return idPattern.MatchString(s) }

func validTimestamp(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}

// CanonicalCapabilities returns a sorted copy for stable audit
// and comparison. Validation should run first; this helper never mutates input.
func CanonicalCapabilities(values []string) []string {
	out := append([]string(nil), values...)
	// Sorting only; validation rejects whitespace and duplicates before this helper is used.
	sort.Strings(out)
	return out
}
