package smolswarm

import "testing"

func TestValidateBoardProtocol(t *testing.T) {
	selfVerify := []Message{
		{ID: "c1", ActorID: "a1", ModelFamily: "qwen", Kind: KindClaim},
		{ID: "v1", ParentID: "c1", ActorID: "a1", ModelFamily: "qwen", Kind: KindVerify, EvidenceHash: "deadbeef1234"},
	}
	if _, err := ValidateBoard(selfVerify); err == nil {
		t.Fatal("self-VERIFY must be rejected")
	}

	openChallenge := []Message{
		{ID: "c1", ActorID: "a1", ModelFamily: "qwen", Kind: KindClaim},
		{ID: "v1", ParentID: "c1", ActorID: "a2", ModelFamily: "qwen", Kind: KindVerify, EvidenceHash: "deadbeef1234"},
		{ID: "ch1", ParentID: "c1", ActorID: "a3", ModelFamily: "llama", Kind: KindChallenge},
		{ID: "f1", ActorID: "a4", ModelFamily: "qwen", Kind: KindFinal},
	}
	if _, err := ValidateBoard(openChallenge); err == nil {
		t.Fatal("FINAL with unresolved CHALLENGE must be rejected")
	}

	valid := []Message{
		{ID: "p1", ActorID: "a1", ModelFamily: "qwen", Kind: KindPlan},
		{ID: "c1", ParentID: "p1", ActorID: "a1", ModelFamily: "qwen", Kind: KindClaim},
		{ID: "v1", ParentID: "c1", ActorID: "a2", ModelFamily: "qwen", Kind: KindVerify, EvidenceHash: "deadbeef1234"},
		{ID: "ch1", ParentID: "c1", ActorID: "a3", ModelFamily: "llama", Kind: KindChallenge, ResolvedBy: "test-suite-sha"},
		{ID: "f1", ActorID: "a4", ModelFamily: "qwen", Kind: KindFinal},
	}
	rep, err := ValidateBoard(valid)
	if err != nil || !rep.Valid || rep.VerifiedClaims != 1 || rep.DistinctActors != 4 {
		t.Fatalf("unexpected valid report %+v err=%v", rep, err)
	}
}
