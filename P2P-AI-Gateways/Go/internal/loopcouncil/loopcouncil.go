// =============================================================================
// File: P2P-AI-Gateways/Go/internal/loopcouncil/loopcouncil.go
// Purpose: Maker/Checker peer verification (rejecting maker == checker),
//          LLM-Council quorum tallying with deterministic fail-closed
//          tie-breaks, and a forward-only Kanban human-gate state machine
//          (draft -> proposed -> checked -> approved -> done) blocking jumps
//          to done (P2P-NEXT-LOOP-03).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/binary,
//            encoding/hex, errors, fmt, math/bits, sort, strings, time)
//   - fails: ErrInvalidID, ErrInvalidDigest, ErrInvalidText, ErrSameMakerChecker,
//            ErrInvalidAttestation, ErrArtifactMismatch, ErrDuplicateVoter,
//            ErrTooManyVotes, ErrInvalidQuorum, ErrInvalidDecision,
//            ErrInvalidWeight, ErrOverflow, ErrInvalidTransition,
//            ErrHumanGateRequired, ErrHistoryFull
//   - provide: MakerSubmission, CheckerAttestation, VerifyMakerChecker,
//              VoteDecision, TieBreakPolicy, CouncilPolicy,
//              DefaultCouncilPolicy, CouncilVote, CouncilOutcome,
//              CouncilResult, TallyCouncilVotes, KanbanState,
//              TransitionRequest, TransitionEvent, KanbanItem, NewKanbanItem
//
// Security:
//   - CWE-20: allow-list validation of peer IDs, item IDs, printable text,
//     64-char lower-hex SHA-256 digests, vote weights, and enum values.
//   - CWE-190: overflow-safe uint64 vote-weight accumulation.
//   - CWE-284 / CWE-863: separation of duties rejects case-folded
//     maker == checker and requires an independent human actor for approved
//     and done transitions; state machine blocks skipping gates.
//   - CWE-400: caps council ballot counts and transition audit history length.
// =============================================================================

package loopcouncil

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"time"
)

const (
	// MaxIDBytes bounds item, maker, checker, voter, and human actor IDs.
	MaxIDBytes = 128
	// MaxTextBytes bounds summaries, check notes, and vote rationales.
	MaxTextBytes = 1024
	// MaxCouncilVotes caps ballots accepted in a single council tally (CWE-400).
	MaxCouncilVotes = 64
	// MaxVoteWeight bounds individual ballot weight to prevent domination.
	MaxVoteWeight uint32 = 100
	// DefaultQuorumWeight is the default required total voting weight.
	DefaultQuorumWeight uint64 = 2
	// DefaultMinVoters is the default minimum distinct ballots required.
	DefaultMinVoters = 2
	// MaxHistoryEntries caps audit events stored on a KanbanItem (CWE-400).
	MaxHistoryEntries = 64

	sha256HexLen = 64
)

// VoteDecision names one ballot choice in a council tally.
type VoteDecision string

const (
	// VoteApprove supports advancing the proposal.
	VoteApprove VoteDecision = "approve"
	// VoteReject opposes advancing the proposal.
	VoteReject VoteDecision = "reject"
	// VoteAbstain participates in quorum without choosing approve or reject.
	VoteAbstain VoteDecision = "abstain"
)

// TieBreakPolicy chooses the deterministic outcome when approve and reject tie.
type TieBreakPolicy string

const (
	// TieBreakReject fails closed on ties (default).
	TieBreakReject TieBreakPolicy = "reject"
	// TieBreakAbstain leaves the proposal undecided (not approved) on ties.
	TieBreakAbstain TieBreakPolicy = "abstain"
)

// CouncilOutcome summarizes the verdict of TallyCouncilVotes.
type CouncilOutcome string

const (
	// OutcomeApproved indicates quorum was met and approve weight strictly led.
	OutcomeApproved CouncilOutcome = "approved"
	// OutcomeRejected indicates quorum was met and reject weight led or won tie.
	OutcomeRejected CouncilOutcome = "rejected"
	// OutcomeNoQuorum indicates minimum voter count or total weight was not met.
	OutcomeNoQuorum CouncilOutcome = "no_quorum"
	// OutcomeUndecided indicates a tie under TieBreakAbstain or all-abstain quorum.
	OutcomeUndecided CouncilOutcome = "undecided"
)

// KanbanState is a step in the gated workflow state machine.
type KanbanState string

const (
	// StateDraft is the initial author-editable state.
	StateDraft KanbanState = "draft"
	// StateProposed indicates the maker submitted an artifact for peer check.
	StateProposed KanbanState = "proposed"
	// StateChecked indicates an independent checker verified the artifact.
	StateChecked KanbanState = "checked"
	// StateApproved indicates council quorum plus human gate approval passed.
	StateApproved KanbanState = "approved"
	// StateDone is the terminal state requiring human completion confirmation.
	StateDone KanbanState = "done"
)

var (
	// ErrInvalidID indicates a blank, oversized, or malformed identifier.
	ErrInvalidID = errors.New("loopcouncil: invalid identifier")
	// ErrInvalidDigest indicates a malformed or zero SHA-256 hex digest.
	ErrInvalidDigest = errors.New("loopcouncil: invalid sha256 digest")
	// ErrInvalidText indicates oversized or control-character text.
	ErrInvalidText = errors.New("loopcouncil: invalid text field")
	// ErrSameMakerChecker indicates maker and checker/voter/approver collide.
	ErrSameMakerChecker = errors.New("loopcouncil: maker and checker must be distinct peers")
	// ErrInvalidAttestation indicates a checker rejected or left invalid proof.
	ErrInvalidAttestation = errors.New("loopcouncil: checker attestation did not approve")
	// ErrArtifactMismatch indicates item ID or digest disagreement.
	ErrArtifactMismatch = errors.New("loopcouncil: item id or artifact digest mismatch")
	// ErrDuplicateVoter indicates a voter submitted more than one ballot.
	ErrDuplicateVoter = errors.New("loopcouncil: duplicate voter id")
	// ErrTooManyVotes indicates ballot slice exceeded MaxCouncilVotes.
	ErrTooManyVotes = errors.New("loopcouncil: too many council votes")
	// ErrInvalidQuorum indicates invalid quorum or tie-break policy config.
	ErrInvalidQuorum = errors.New("loopcouncil: invalid council policy")
	// ErrInvalidDecision indicates an unknown VoteDecision string.
	ErrInvalidDecision = errors.New("loopcouncil: invalid vote decision")
	// ErrInvalidWeight indicates zero or oversized ballot weight.
	ErrInvalidWeight = errors.New("loopcouncil: invalid vote weight")
	// ErrOverflow indicates uint64 counter overflow.
	ErrOverflow = errors.New("loopcouncil: integer overflow")
	// ErrInvalidTransition indicates a forbidden or skipped Kanban transition.
	ErrInvalidTransition = errors.New("loopcouncil: invalid kanban transition")
	// ErrHumanGateRequired indicates approved/done lacks human gate confirmation.
	ErrHumanGateRequired = errors.New("loopcouncil: human gate approval required")
	// ErrHistoryFull indicates audit history reached MaxHistoryEntries.
	ErrHistoryFull = errors.New("loopcouncil: kanban history limit reached")
)

// MakerSubmission describes an artifact proposed by the maker peer.
type MakerSubmission struct {
	ItemID         string
	ArtifactDigest string
	MakerID        string
	Summary        string
	CreatedAt      time.Time
}

// CheckerAttestation records an independent peer check of a maker submission.
type CheckerAttestation struct {
	ItemID         string
	ArtifactDigest string
	CheckerID      string
	Approved       bool
	Notes          string
	CheckedAt      time.Time
}

// VerifyMakerChecker enforces separation of duties between maker and checker,
// matching item ID and artifact digest, and confirming checker approval.
func VerifyMakerChecker(sub MakerSubmission, att CheckerAttestation) error {
	if !validID(sub.ItemID) || !validID(sub.MakerID) || !validID(att.ItemID) || !validID(att.CheckerID) {
		return ErrInvalidID
	}
	if !validSHA256Hex(sub.ArtifactDigest) || !validSHA256Hex(att.ArtifactDigest) {
		return ErrInvalidDigest
	}
	if !validOptionalText(sub.Summary) || !validOptionalText(att.Notes) {
		return ErrInvalidText
	}
	if sub.ItemID != att.ItemID || sub.ArtifactDigest != att.ArtifactDigest {
		return ErrArtifactMismatch
	}
	// SECURITY: case-folded comparison blocks trivial identity casing bypass.
	if strings.EqualFold(sub.MakerID, att.CheckerID) {
		return ErrSameMakerChecker
	}
	if !sub.CreatedAt.IsZero() && !att.CheckedAt.IsZero() && att.CheckedAt.Before(sub.CreatedAt) {
		return ErrInvalidAttestation
	}
	if !att.Approved {
		return ErrInvalidAttestation
	}
	return nil
}

// CouncilPolicy configures quorum thresholds and deterministic tie-breaking.
type CouncilPolicy struct {
	MinVoters      int
	QuorumWeight   uint64
	TieBreakPolicy TieBreakPolicy
}

// DefaultCouncilPolicy returns a fail-closed policy requiring at least 2
// distinct ballots, weight 2, and rejecting ties.
func DefaultCouncilPolicy() CouncilPolicy {
	return CouncilPolicy{
		MinVoters:      DefaultMinVoters,
		QuorumWeight:   DefaultQuorumWeight,
		TieBreakPolicy: TieBreakReject,
	}
}

// CouncilVote is one weighted peer ballot on a specific item and artifact digest.
type CouncilVote struct {
	ItemID         string
	ArtifactDigest string
	VoterID        string
	Decision       VoteDecision
	Weight         uint32
	Rationale      string
}

// CouncilResult holds deterministic quorum totals, verdict, and audit digest.
type CouncilResult struct {
	ItemID          string
	ArtifactDigest  string
	Outcome         CouncilOutcome
	ApproveWeight   uint64
	RejectWeight    uint64
	AbstainWeight   uint64
	TotalWeight     uint64
	VoterCount      int
	QuorumMet       bool
	TieBreakApplied bool
	VoterOrder      []string
	TallyDigest     string
}

// TallyCouncilVotes validates ballots and computes a deterministic quorum verdict.
// If makerID is non-empty, ballots cast by the maker are rejected.
func TallyCouncilVotes(
	itemID, artifactDigest, makerID string,
	policy CouncilPolicy,
	votes []CouncilVote,
) (CouncilResult, error) {
	if !validID(itemID) {
		return CouncilResult{}, ErrInvalidID
	}
	if makerID != "" && !validID(makerID) {
		return CouncilResult{}, ErrInvalidID
	}
	if !validSHA256Hex(artifactDigest) {
		return CouncilResult{}, ErrInvalidDigest
	}
	if policy.MinVoters < 1 || policy.MinVoters > MaxCouncilVotes || policy.QuorumWeight == 0 {
		return CouncilResult{}, ErrInvalidQuorum
	}
	if policy.TieBreakPolicy != TieBreakReject && policy.TieBreakPolicy != TieBreakAbstain {
		return CouncilResult{}, ErrInvalidQuorum
	}
	if len(votes) > MaxCouncilVotes {
		return CouncilResult{}, ErrTooManyVotes
	}

	seen := make(map[string]struct{}, len(votes))
	sortedVotes := make([]CouncilVote, len(votes))
	var approveW, rejectW, abstainW, totalW uint64

	for i, v := range votes {
		if !validID(v.ItemID) || !validID(v.VoterID) {
			return CouncilResult{}, ErrInvalidID
		}
		if !validSHA256Hex(v.ArtifactDigest) {
			return CouncilResult{}, ErrInvalidDigest
		}
		if !validOptionalText(v.Rationale) {
			return CouncilResult{}, ErrInvalidText
		}
		if v.ItemID != itemID || v.ArtifactDigest != artifactDigest {
			return CouncilResult{}, ErrArtifactMismatch
		}
		// SECURITY: maker cannot vote on their own submission.
		if makerID != "" && strings.EqualFold(v.VoterID, makerID) {
			return CouncilResult{}, ErrSameMakerChecker
		}
		if v.Weight == 0 || v.Weight > MaxVoteWeight {
			return CouncilResult{}, ErrInvalidWeight
		}
		normVoter := strings.ToLower(v.VoterID)
		if _, dup := seen[normVoter]; dup {
			return CouncilResult{}, ErrDuplicateVoter
		}
		seen[normVoter] = struct{}{}

		w := uint64(v.Weight)
		var err error
		switch v.Decision {
		case VoteApprove:
			approveW, err = addUint64(approveW, w)
		case VoteReject:
			rejectW, err = addUint64(rejectW, w)
		case VoteAbstain:
			abstainW, err = addUint64(abstainW, w)
		default:
			return CouncilResult{}, ErrInvalidDecision
		}
		if err != nil {
			return CouncilResult{}, err
		}
		totalW, err = addUint64(totalW, w)
		if err != nil {
			return CouncilResult{}, err
		}
		sortedVotes[i] = v
	}

	// Deterministic ballot order before hashing.
	sort.Slice(sortedVotes, func(i, j int) bool {
		li, lj := strings.ToLower(sortedVotes[i].VoterID), strings.ToLower(sortedVotes[j].VoterID)
		if li != lj {
			return li < lj
		}
		return sortedVotes[i].VoterID < sortedVotes[j].VoterID
	})
	order := make([]string, len(sortedVotes))
	for i, v := range sortedVotes {
		order[i] = v.VoterID
	}

	quorumMet := len(sortedVotes) >= policy.MinVoters && totalW >= policy.QuorumWeight
	outcome := OutcomeNoQuorum
	tieBreak := false
	if quorumMet {
		switch {
		case approveW == 0 && rejectW == 0:
			outcome = OutcomeUndecided
		case approveW > rejectW:
			outcome = OutcomeApproved
		case rejectW > approveW:
			outcome = OutcomeRejected
		default:
			// SECURITY: ties never auto-approve.
			tieBreak = true
			if policy.TieBreakPolicy == TieBreakAbstain {
				outcome = OutcomeUndecided
			} else {
				outcome = OutcomeRejected
			}
		}
	}

	return CouncilResult{
		ItemID:          itemID,
		ArtifactDigest:  artifactDigest,
		Outcome:         outcome,
		ApproveWeight:   approveW,
		RejectWeight:    rejectW,
		AbstainWeight:   abstainW,
		TotalWeight:     totalW,
		VoterCount:      len(sortedVotes),
		QuorumMet:       quorumMet,
		TieBreakApplied: tieBreak,
		VoterOrder:      order,
		TallyDigest:     computeTallyDigest(itemID, artifactDigest, policy, sortedVotes, outcome),
	}, nil
}

// TransitionRequest carries evidence required to advance a KanbanItem.
type TransitionRequest struct {
	Target        KanbanState
	ActorID       string
	Note          string
	Timestamp     time.Time
	Attestation   *CheckerAttestation
	Council       *CouncilResult
	HumanApproved bool
	HumanActorID  string
}

// TransitionEvent records one accepted Kanban state change.
type TransitionEvent struct {
	From      KanbanState
	To        KanbanState
	ActorID   string
	Note      string
	Timestamp time.Time
}

// KanbanItem enforces the strict forward-only state machine:
// draft -> proposed -> checked -> approved -> done.
type KanbanItem struct {
	itemID         string
	artifactDigest string
	makerID        string
	state          KanbanState
	createdAt      time.Time
	history        []TransitionEvent
}

// NewKanbanItem creates a new item in StateDraft.
func NewKanbanItem(itemID, artifactDigest, makerID string, createdAt time.Time) (*KanbanItem, error) {
	if !validID(itemID) || !validID(makerID) {
		return nil, ErrInvalidID
	}
	if !validSHA256Hex(artifactDigest) {
		return nil, ErrInvalidDigest
	}
	return &KanbanItem{
		itemID:         itemID,
		artifactDigest: artifactDigest,
		makerID:        makerID,
		state:          StateDraft,
		createdAt:      createdAt,
		history:        make([]TransitionEvent, 0, 8),
	}, nil
}

// State returns the current workflow state.
func (k *KanbanItem) State() KanbanState { return k.state }

// History returns a copy of the bounded transition audit log.
func (k *KanbanItem) History() []TransitionEvent {
	out := make([]TransitionEvent, len(k.history))
	copy(out, k.history)
	return out
}

// Transition validates and applies a single forward gate transition.
// Direct jumps (such as draft -> done or proposed -> done) are always blocked.
func (k *KanbanItem) Transition(req TransitionRequest) error {
	if k == nil {
		return ErrInvalidTransition
	}
	if !validID(req.ActorID) {
		return ErrInvalidID
	}
	if !validOptionalText(req.Note) {
		return ErrInvalidText
	}
	if len(k.history) >= MaxHistoryEntries {
		return ErrHistoryFull
	}

	// SECURITY: explicit step table blocks skipping any review or human gate.
	expectedNext, ok := nextState(k.state)
	if !ok || req.Target != expectedNext {
		if req.Target == StateDone || req.Target == StateApproved {
			return fmt.Errorf("%w: %s -> %s blocked (%w)", ErrInvalidTransition, k.state, req.Target, ErrHumanGateRequired)
		}
		return fmt.Errorf("%w: cannot transition %s -> %s", ErrInvalidTransition, k.state, req.Target)
	}

	switch req.Target {
	case StateProposed:
		if !strings.EqualFold(req.ActorID, k.makerID) {
			return fmt.Errorf("%w: only maker may propose", ErrInvalidTransition)
		}

	case StateChecked:
		if req.Attestation == nil {
			return ErrInvalidAttestation
		}
		sub := MakerSubmission{
			ItemID:         k.itemID,
			ArtifactDigest: k.artifactDigest,
			MakerID:        k.makerID,
			CreatedAt:      k.createdAt,
		}
		if err := VerifyMakerChecker(sub, *req.Attestation); err != nil {
			return err
		}

	case StateApproved:
		if req.Council == nil || req.Council.ItemID != k.itemID || req.Council.ArtifactDigest != k.artifactDigest {
			return ErrArtifactMismatch
		}
		if !req.Council.QuorumMet || req.Council.Outcome != OutcomeApproved {
			return fmt.Errorf("%w: council outcome is %s", ErrInvalidTransition, req.Council.Outcome)
		}
		if !req.HumanApproved || !validID(req.HumanActorID) {
			return ErrHumanGateRequired
		}
		if strings.EqualFold(req.HumanActorID, k.makerID) {
			return ErrSameMakerChecker
		}

	case StateDone:
		if !req.HumanApproved || !validID(req.HumanActorID) {
			return ErrHumanGateRequired
		}
		if strings.EqualFold(req.HumanActorID, k.makerID) {
			return ErrSameMakerChecker
		}
	}

	ev := TransitionEvent{
		From:      k.state,
		To:        req.Target,
		ActorID:   req.ActorID,
		Note:      req.Note,
		Timestamp: req.Timestamp,
	}
	k.state = req.Target
	k.history = append(k.history, ev)
	return nil
}

func nextState(s KanbanState) (KanbanState, bool) {
	switch s {
	case StateDraft:
		return StateProposed, true
	case StateProposed:
		return StateChecked, true
	case StateChecked:
		return StateApproved, true
	case StateApproved:
		return StateDone, true
	default:
		return "", false
	}
}

func computeTallyDigest(itemID, artifactDigest string, policy CouncilPolicy, votes []CouncilVote, outcome CouncilOutcome) string {
	h := sha256.New()
	h.Write([]byte("P2PGPU-LOOPCOUNCIL-TALLY-V1\x00"))
	writeStr(h, itemID)
	writeStr(h, artifactDigest)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(policy.MinVoters))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], policy.QuorumWeight)
	h.Write(buf[:])
	writeStr(h, string(policy.TieBreakPolicy))
	for _, v := range votes {
		writeStr(h, v.VoterID)
		writeStr(h, string(v.Decision))
		binary.BigEndian.PutUint32(buf[:4], v.Weight)
		h.Write(buf[:4])
	}
	writeStr(h, string(outcome))
	return hex.EncodeToString(h.Sum(nil))
}

func writeStr(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func addUint64(a, b uint64) (uint64, error) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, ErrOverflow
	}
	return sum, nil
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validOptionalText(s string) bool {
	if len(s) > MaxTextBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func validSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}
