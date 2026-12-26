package gateway

import "testing"

func TestSubthreadMessagingAndDeterministicSyncMerge(t *testing.T) {
	board := NewSubthreadBoard()
	if err := board.PostMessage(SubthreadMessage{
		ID:             "m1",
		ParentThreadID: "orch-1",
		FromSubthread:  "sub-1",
		Kind:           "status",
		Text:           "Implementing auth handler",
	}); err != nil {
		t.Fatalf("PostMessage: %v", err)
	}
	if msgs := board.MessagesForParent("orch-1"); len(msgs) != 1 || msgs[0].Text == "" {
		t.Fatalf("unexpected messages: %+v", msgs)
	}

	// 3 parallel subthreads: sub-1 and sub-3 both edit src/router.go (conflict); sub-2 is clean.
	conflicting := []SubthreadDispatchResult{
		{ParentThreadID: "orch-1", SubthreadID: "sub-1", Status: "completed", DiffPatch: "diff --git a/src/router.go b/src/router.go\n+++ b/src/router.go"},
		{ParentThreadID: "orch-1", SubthreadID: "sub-2", Status: "completed", DiffPatch: "diff --git a/src/ui.tsx b/src/ui.tsx\n+++ b/src/ui.tsx"},
		{ParentThreadID: "orch-1", SubthreadID: "sub-3", Status: "completed", DiffPatch: "diff --git a/src/router.go b/src/router.go\n+++ b/src/router.go"},
	}
	rep := ReconcileSubthreads(conflicting)
	if rep.ReadyToMerge {
		t.Fatal("expected ReadyToMerge=false when conflict exists")
	}
	if len(rep.Conflicts) != 1 || rep.Conflicts[0].Path != "src/router.go" {
		t.Fatalf("expected conflict on src/router.go, got %+v", rep.Conflicts)
	}
	if len(rep.CleanSubthreads) != 1 || rep.CleanSubthreads[0] != "sub-2" {
		t.Fatalf("expected clean sub-2, got %+v", rep.CleanSubthreads)
	}

	// Non-conflicting parallel subthreads are ReadyToMerge.
	clean := []SubthreadDispatchResult{
		{ParentThreadID: "orch-1", SubthreadID: "sub-1", Status: "completed", DiffPatch: "diff --git a/a.go b/a.go"},
		{ParentThreadID: "orch-1", SubthreadID: "sub-2", Status: "completed", DiffPatch: "diff --git a/b.go b/b.go"},
		{ParentThreadID: "orch-1", SubthreadID: "sub-3", Status: "completed", DiffPatch: "diff --git a/c.go b/c.go"},
	}
	repClean := ReconcileSubthreads(clean)
	if !repClean.ReadyToMerge || len(repClean.Conflicts) != 0 || len(repClean.CleanSubthreads) != 3 {
		t.Fatalf("expected ReadyToMerge=true with 3 clean subthreads, got %+v", repClean)
	}
}
