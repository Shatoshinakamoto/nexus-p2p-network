package nexusworkflow

import (
	"os"
	"testing"
)

func TestGatewayUsesSharedWorkerWorkflowContract(t *testing.T) {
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
	for _, name := range []string{
		"job.duplicate-key.json",
		"job.unknown-field.json",
		"job.null-task-array.json",
		"job.invalid-timestamp.json",
		"job.invalid-digest.json",
		"job.cyclic-dag.json",
	} {
		invalidRaw, err := os.ReadFile("testdata/invalid/" + name)
		if err != nil {
			t.Fatal(err)
		}
		invalidJob, decodeErr := DecodeStrict[Job](invalidRaw)
		if decodeErr == nil && ValidateJob(invalidJob) == nil {
			t.Errorf("gateway facade accepted invalid fixture %s", name)
		}
	}
}
