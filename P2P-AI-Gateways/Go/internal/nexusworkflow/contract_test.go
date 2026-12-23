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
}
