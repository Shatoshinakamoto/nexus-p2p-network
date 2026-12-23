package workflowcontract

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func i64(v int64) *int64 { return &v }

func validBudget() ResourceBudget {
	return ResourceBudget{MaxWallTimeMS: i64(10_000), MaxMemoryBytes: i64(1 << 20), MaxNetworkBytes: i64(0)}
}

func validTask(id string, deps ...string) Task {
	return Task{
		TaskID: id, Kind: "repository.inspect",
		InputArtifacts: []ArtifactRef{}, RequiredCapabilities: []string{"filesystem.read"},
		DependsOn: append([]string{}, deps...), Budget: validBudget(), RetryPolicy: "idempotent_only",
		SideEffectClass: "read_only",
	}
}

func validJob() Job {
	return Job{
		SchemaVersion: SchemaVersion, JobID: "job:001", TenantID: "tenant:001",
		OwnerID: "user:001", ProjectID: "project:001", CreatedAt: "2026-12-23T12:00:00Z",
		PolicySnapshotID: "policy:001", RequestedEgress: "none", Budget: validBudget(),
		Tasks: []Task{validTask("task:a"), validTask("task:b", "task:a")},
	}
}


func TestSharedWorkflowV1ReadOnlyFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/job.read-only.example.json")
	if err != nil {
		t.Fatal(err)
	}
	job, err := DecodeStrict[Job](raw)
	if err != nil {
		t.Fatalf("shared workflow-v1 fixture rejected: %v", err)
	}
	if err := ValidateJob(job); err != nil {
		t.Fatalf("shared workflow-v1 fixture failed semantic validation: %v", err)
	}
	if job.SchemaVersion != SchemaVersion || job.RequestedEgress != "none" || len(job.Tasks) != 1 {
		t.Fatalf("fixture contract drifted: version=%q egress=%q tasks=%d", job.SchemaVersion, job.RequestedEgress, len(job.Tasks))
	}
}


func TestSharedWorkflowV1RejectsInvalidFixtures(t *testing.T) {
	names := []string{
		"job.duplicate-key.json",
		"job.unknown-field.json",
		"job.null-task-array.json",
		"job.invalid-timestamp.json",
		"job.invalid-digest.json",
		"job.cyclic-dag.json",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/invalid/" + name)
			if err != nil {
				t.Fatal(err)
			}
			job, decodeErr := DecodeStrict[Job](raw)
			if decodeErr == nil {
				if validateErr := ValidateJob(job); validateErr == nil {
					t.Fatal("invalid shared fixture was accepted")
				}
			}
		})
	}
}

func TestDecodeStrictRejectsUnknownAndTrailingFields(t *testing.T) {
	raw, err := json.Marshal(validJob())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStrict[Job](raw); err != nil {
		t.Fatalf("valid job rejected: %v", err)
	}

	withSecret := strings.TrimSuffix(string(raw), "}") + `, "api_key":"secret"}`
	if _, err := DecodeStrict[Job]([]byte(withSecret)); err == nil {
		t.Fatal("unknown credential-shaped field was accepted")
	}
	if _, err := DecodeStrict[Job](append(raw, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON value was accepted")
	}
}

func TestDecodeStrictRejectsNullOptionalProperties(t *testing.T) {
	raw, err := json.Marshal(validJob())
	if err != nil {
		t.Fatal(err)
	}
	withNull := strings.Replace(string(raw), `"input_artifacts":[]`, `"input_artifacts":null`, 1)
	if _, err := DecodeStrict[Job]([]byte(withNull)); err == nil {
		t.Fatal("null optional/required array was accepted")
	}
	withNullMetadata := strings.TrimSuffix(string(raw), "}") + `, "metadata":null}`
	if _, err := DecodeStrict[Job]([]byte(withNullMetadata)); err == nil {
		t.Fatal("null metadata object was accepted")
	}
	withScalarNull := strings.TrimSuffix(string(raw), "}") + `, "metadata":{"nullable":null}}`
	job, err := DecodeStrict[Job]([]byte(withScalarNull))
	if err != nil {
		t.Fatalf("nullable metadata scalar rejected: %v", err)
	}
	if err := ValidateJob(job); err != nil {
		t.Fatalf("valid nullable metadata rejected: %v", err)
	}
}

func TestDecodeStrictBoundsJSONNesting(t *testing.T) {
	nested := strings.Repeat(`{"x":`, maxJSONDepth+2) + `null` + strings.Repeat("}", maxJSONDepth+2)
	raw := []byte(`{"schema_version":"1.0","event_id":"event:001","job_id":"job:001","event_type":"job.queued","sequence":1,"occurred_at":"2026-12-23T12:00:00Z","payload":` + nested + `}`)
	if _, err := DecodeStrict[Event](raw); err == nil {
		t.Fatal("excessively nested event payload was accepted")
	}
}

func TestValidateJobEnforcesDAGAndBounds(t *testing.T) {
	if err := ValidateJob(validJob()); err != nil {
		t.Fatalf("valid DAG rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Job)
	}{
		{"missing dependency", func(j *Job) { j.Tasks[1].DependsOn = []string{"task:missing"} }},
		{"cycle", func(j *Job) { j.Tasks[0].DependsOn = []string{"task:b"} }},
		{"duplicate task id", func(j *Job) { j.Tasks[1].TaskID = j.Tasks[0].TaskID }},
		{"nil required array", func(j *Job) { j.Tasks[0].RequiredCapabilities = nil }},
		{"duplicate capability", func(j *Job) { j.Tasks[0].RequiredCapabilities = []string{"filesystem.read", "filesystem.read"} }},
		{"unsafe egress", func(j *Job) { j.RequestedEgress = "anywhere" }},
		{"missing budget bound", func(j *Job) { j.Budget = ResourceBudget{} }},
		{"oversized wall time", func(j *Job) { j.Budget.MaxWallTimeMS = i64(maxWallTimeMS + 1) }},
		{"nested metadata", func(j *Job) { j.Metadata = map[string]any{"bad": []any{"nested"}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := validJob()
			tc.mutate(&j)
			if err := ValidateJob(j); err == nil {
				t.Fatal("invalid job accepted")
			}
		})
	}
}

func TestValidateEventLeaseApprovalAndVerification(t *testing.T) {
	event := Event{
		SchemaVersion: SchemaVersion, EventID: "event:001", JobID: "job:001",
		EventType: "job.queued", Sequence: 1, OccurredAt: "2026-12-23T12:00:00Z",
		Payload: map[string]any{"source": "test"},
	}
	if err := ValidateEvent(event); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	event.Sequence = 0
	if err := ValidateEvent(event); err == nil {
		t.Fatal("zero sequence accepted")
	}

	lease := WorkerLease{
		LeaseID: "lease:001", JobID: "job:001", TaskID: "task:001", WorkerID: "worker:001",
		IssuedAt: "2026-12-23T12:00:00Z", ExpiresAt: "2026-12-23T12:01:00Z",
		CapabilityGrants: []string{"filesystem.read"}, PolicySnapshotID: "policy:001",
	}
	if err := ValidateLease(lease); err != nil {
		t.Fatalf("valid lease rejected: %v", err)
	}
	lease.ExpiresAt = lease.IssuedAt
	if err := ValidateLease(lease); err == nil {
		t.Fatal("non-positive lease duration accepted")
	}

	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	approval := Approval{
		ApprovalID: "approval:001", JobID: "job:001", TaskID: "task:001",
		OperationDigest: digestA, TargetDigest: digestB, RequestedBy: "user:001",
		ExpiresAt: "2026-12-23T12:01:00Z", Status: "pending",
	}
	if err := ValidateApproval(approval); err != nil {
		t.Fatalf("valid approval rejected: %v", err)
	}
	approval.OperationDigest = "sha256:bad"
	if err := ValidateApproval(approval); err == nil {
		t.Fatal("malformed approval digest accepted")
	}

	verification := VerificationResult{
		VerificationID: "verify:001", JobID: "job:001", TaskID: "task:001",
		Status: "not_run", Checks: []VerificationCheck{{CheckID: "check:001", Status: "not_run"}},
		VerifiedAt: "2026-12-23T12:00:00Z",
	}
	if err := ValidateVerification(verification); err != nil {
		t.Fatalf("valid verification rejected: %v", err)
	}
	verification.Checks[0].Status = "success"
	if err := ValidateVerification(verification); err == nil {
		t.Fatal("unknown check status accepted")
	}
}

func TestValidateArtifactDigestAndTimestampBounds(t *testing.T) {
	a := ArtifactRef{
		ArtifactID: "artifact:001", Digest: "sha256:" + strings.Repeat("c", 64),
		MediaType: "text/plain", SizeBytes: 4, Classification: "internal",
		Filename: "../secret.txt", CreatedAt: "2026-12-23T12:00:00Z",
	}
	// The wire contract treats filename as display metadata, not a filesystem path.
	// Consumers must never use it as a destination path; path policy is enforced at storage.
	if err := ValidateArtifact(a); err != nil {
		t.Fatalf("display filename rejected unexpectedly: %v", err)
	}
	a.Digest = "sha256:invalid"
	if err := ValidateArtifact(a); err == nil {
		t.Fatal("malformed digest accepted")
	}
	if validTimestamp("2026-02-30T12:00:00Z") {
		t.Fatal("impossible calendar date accepted")
	}
}
