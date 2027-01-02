package loopcouncil

import (
	"errors"
	"testing"
	"time"
)

const councilDigest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

func TestVerifyMakerChecker(t *testing.T) {
	t0 := time.Now().UTC()
	sub := MakerSubmission{
		ItemID:         "item-1",
		ArtifactDigest: councilDigest,
		MakerID:        "peer-Alice",
		Summary:        "add guard",
		CreatedAt:      t0,
	}
	att := CheckerAttestation{
		ItemID:         "item-1",
		ArtifactDigest: councilDigest,
		CheckerID:      "peer-bob",
		Approved:       true,
		Notes:          "looks good",
		CheckedAt:      t0.Add(time.Minute),
	}
	if err := VerifyMakerChecker(sub, att); err != nil {
		t.Fatalf("expected valid maker/checker, got %v", err)
	}

	// Same identity (including case-fold) must fail.
	same := att
	same.CheckerID = "peer-alice"
	if err := VerifyMakerChecker(sub, same); !errors.Is(err, ErrSameMakerChecker) {
		t.Fatalf("expected ErrSameMakerChecker, got %v", err)
	}

	// Rejected attestation must fail.
	rej := att
	rej.Approved = false
	if err := VerifyMakerChecker(sub, rej); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("expected ErrInvalidAttestation, got %v", err)
	}

	// Artifact digest mismatch must fail.
	bad := att
	bad.ArtifactDigest = "1111111111111111111111111111111111111111111111111111111111111111"
	if err := VerifyMakerChecker(sub, bad); !errors.Is(err, ErrArtifactMismatch) {
		t.Fatalf("expected ErrArtifactMismatch, got %v", err)
	}

	// Backdated check must fail.
	early := att
	early.CheckedAt = t0.Add(-time.Second)
	if err := VerifyMakerChecker(sub, early); !errors.Is(err, ErrInvalidAttestation) {
		t.Fatalf("expected ErrInvalidAttestation for backdated check, got %v", err)
	}
}

func TestTallyCouncilVotesDeterministic(t *testing.T) {
	pol := DefaultCouncilPolicy()

	votesA := []CouncilVote{
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v2", Decision: VoteApprove, Weight: 1},
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v1", Decision: VoteApprove, Weight: 2},
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v3", Decision: VoteReject, Weight: 1},
	}
	votesB := []CouncilVote{votesA[2], votesA[0], votesA[1]}

	resA, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, votesA)
	if err != nil {
		t.Fatalf("TallyCouncilVotes A: %v", err)
	}
	resB, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, votesB)
	if err != nil {
		t.Fatalf("TallyCouncilVotes B: %v", err)
	}
	if resA.Outcome != OutcomeApproved || !resA.QuorumMet || resA.TieBreakApplied {
		t.Fatalf("unexpected outcome: %+v", resA)
	}
	if resA.TallyDigest != resB.TallyDigest {
		t.Fatalf("tally digest not deterministic across input ordering")
	}

	// Tie defaults to fail-closed reject.
	tieVotes := []CouncilVote{
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v1", Decision: VoteApprove, Weight: 2},
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v2", Decision: VoteReject, Weight: 2},
	}
	tieRes, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, tieVotes)
	if err != nil || tieRes.Outcome != OutcomeRejected || !tieRes.TieBreakApplied {
		t.Fatalf("expected fail-closed tie reject: %+v err=%v", tieRes, err)
	}

	// TieBreakAbstain yields undecided.
	polAbstain := pol
	polAbstain.TieBreakPolicy = TieBreakAbstain
	absRes, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", polAbstain, tieVotes)
	if err != nil || absRes.Outcome != OutcomeUndecided || !absRes.TieBreakApplied {
		t.Fatalf("expected tie undecided: %+v err=%v", absRes, err)
	}

	// Below quorum.
	oneVote := []CouncilVote{{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v1", Decision: VoteApprove, Weight: 5}}
	noQ, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, oneVote)
	if err != nil || noQ.QuorumMet || noQ.Outcome != OutcomeNoQuorum {
		t.Fatalf("expected no_quorum: %+v err=%v", noQ, err)
	}

	// Maker self-vote and duplicate voter rejected.
	selfVote := []CouncilVote{{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "MAKER-1", Decision: VoteApprove, Weight: 1}}
	if _, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, selfVote); !errors.Is(err, ErrSameMakerChecker) {
		t.Fatalf("expected ErrSameMakerChecker, got %v", err)
	}
	dupVotes := []CouncilVote{
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v1", Decision: VoteApprove, Weight: 1},
		{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "V1", Decision: VoteApprove, Weight: 1},
	}
	if _, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, dupVotes); !errors.Is(err, ErrDuplicateVoter) {
		t.Fatalf("expected ErrDuplicateVoter, got %v", err)
	}
	badWeight := []CouncilVote{{ItemID: "item-1", ArtifactDigest: councilDigest, VoterID: "v1", Decision: VoteApprove, Weight: MaxVoteWeight + 1}}
	if _, err := TallyCouncilVotes("item-1", councilDigest, "maker-1", pol, badWeight); !errors.Is(err, ErrInvalidWeight) {
		t.Fatalf("expected ErrInvalidWeight, got %v", err)
	}
}

func TestKanbanHumanGateStateMachine(t *testing.T) {
	t0 := time.Now().UTC()
	item, err := NewKanbanItem("item-42", councilDigest, "maker-1", t0)
	if err != nil {
		t.Fatalf("NewKanbanItem: %v", err)
	}

	// Jumping directly to done or approved from draft must fail.
	for _, skip := range []KanbanState{StateChecked, StateApproved, StateDone} {
		if err := item.Transition(TransitionRequest{Target: skip, ActorID: "human-1", HumanApproved: true, HumanActorID: "human-1"}); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("expected jump draft -> %s blocked, got %v", skip, err)
		}
	}

	// Only maker can propose.
	if err := item.Transition(TransitionRequest{Target: StateProposed, ActorID: "other"}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected non-maker propose rejected, got %v", err)
	}
	if err := item.Transition(TransitionRequest{Target: StateProposed, ActorID: "maker-1", Timestamp: t0}); err != nil {
		t.Fatalf("draft -> proposed failed: %v", err)
	}

	// Jumping proposed -> done blocked.
	if err := item.Transition(TransitionRequest{Target: StateDone, ActorID: "human-1", HumanApproved: true, HumanActorID: "human-1"}); !errors.Is(err, ErrHumanGateRequired) {
		t.Fatalf("expected proposed -> done blocked with ErrHumanGateRequired, got %v", err)
	}

	// Self-check blocked.
	selfAtt := CheckerAttestation{ItemID: "item-42", ArtifactDigest: councilDigest, CheckerID: "maker-1", Approved: true, CheckedAt: t0.Add(time.Second)}
	if err := item.Transition(TransitionRequest{Target: StateChecked, ActorID: "maker-1", Attestation: &selfAtt}); !errors.Is(err, ErrSameMakerChecker) {
		t.Fatalf("expected self-check blocked, got %v", err)
	}

	goodAtt := CheckerAttestation{ItemID: "item-42", ArtifactDigest: councilDigest, CheckerID: "checker-1", Approved: true, CheckedAt: t0.Add(time.Second)}
	if err := item.Transition(TransitionRequest{Target: StateChecked, ActorID: "checker-1", Attestation: &goodAtt, Timestamp: t0.Add(time.Second)}); err != nil {
		t.Fatalf("proposed -> checked failed: %v", err)
	}

	// Jumping checked -> done blocked.
	if err := item.Transition(TransitionRequest{Target: StateDone, ActorID: "human-1", HumanApproved: true, HumanActorID: "human-1"}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected checked -> done blocked, got %v", err)
	}

	councilRes, err := TallyCouncilVotes("item-42", councilDigest, "maker-1", DefaultCouncilPolicy(), []CouncilVote{
		{ItemID: "item-42", ArtifactDigest: councilDigest, VoterID: "c1", Decision: VoteApprove, Weight: 1},
		{ItemID: "item-42", ArtifactDigest: councilDigest, VoterID: "c2", Decision: VoteApprove, Weight: 1},
	})
	if err != nil {
		t.Fatalf("TallyCouncilVotes: %v", err)
	}

	// Missing human gate or maker acting as human gate blocked.
	if err := item.Transition(TransitionRequest{Target: StateApproved, ActorID: "bot", Council: &councilRes}); !errors.Is(err, ErrHumanGateRequired) {
		t.Fatalf("expected human gate required, got %v", err)
	}
	if err := item.Transition(TransitionRequest{Target: StateApproved, ActorID: "maker-1", Council: &councilRes, HumanApproved: true, HumanActorID: "maker-1"}); !errors.Is(err, ErrSameMakerChecker) {
		t.Fatalf("expected maker self-human-gate blocked, got %v", err)
	}
	if err := item.Transition(TransitionRequest{Target: StateApproved, ActorID: "human-lead", Council: &councilRes, HumanApproved: true, HumanActorID: "human-lead", Timestamp: t0.Add(2 * time.Second)}); err != nil {
		t.Fatalf("checked -> approved failed: %v", err)
	}

	// Done also requires independent human gate confirmation.
	if err := item.Transition(TransitionRequest{Target: StateDone, ActorID: "bot"}); !errors.Is(err, ErrHumanGateRequired) {
		t.Fatalf("expected done human gate required, got %v", err)
	}
	if err := item.Transition(TransitionRequest{Target: StateDone, ActorID: "human-lead", HumanApproved: true, HumanActorID: "human-lead", Timestamp: t0.Add(3 * time.Second)}); err != nil {
		t.Fatalf("approved -> done failed: %v", err)
	}
	if item.State() != StateDone || len(item.History()) != 4 {
		t.Fatalf("expected done with 4 history entries, got state=%s len=%d", item.State(), len(item.History()))
	}
}
