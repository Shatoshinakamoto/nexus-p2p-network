package agent

import "testing"

func TestDefaultApprovalSAndBuildApprovalView(t *testing.T) {
	if got := DefaultApprovalS(120, 10, 600); got != 60 {
		t.Fatalf("got %d want 60", got)
	}
	if got := DefaultApprovalS(4, 10, 600); got != 10 {
		t.Fatalf("expected floor 10, got %d", got)
	}
	if got := DefaultApprovalS(5000, 10, 600); got != 600 {
		t.Fatalf("expected cap 600, got %d", got)
	}

	ws := BuildApprovalView(ApprovalViewInput{RunID: "r1", ID: "apr_1", Tool: "write_file", AccessClass: "write"})
	if ws["access"] != "write" {
		t.Fatalf("expected write access, got %v", ws["access"])
	}
	conn := BuildApprovalView(ApprovalViewInput{
		RunID: "r1", ID: "apr_2", Tool: "conn_call", AccessClass: "write",
		Connector: "github", ConnectorName: "GitHub", RemoteTool: "create_issue", ConnAccess: "write",
	})
	if conn["access"] != "connector" || conn["connector_access"] != "write" {
		t.Fatalf("connector access isolation violated: %+v", conn)
	}
}
