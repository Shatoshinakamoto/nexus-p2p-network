// =============================================================================
// File: P2P-AI-Gateways/Go/internal/smolswarm/board.go
// Purpose: Async shared message-board protocol validator inspired by
//          huggingface/smol-swarm (Apache-2.0): PLAN -> CLAIM -> VERIFY ->
//          CHALLENGE -> SYNTHESIZE -> FINAL.
// Invariants:
//   - No manager bottleneck required.
//   - VERIFY must be authored by an actor DISTINCT from CLAIM author.
//   - CHALLENGE requires either deterministic tool output hash or rival model family.
//   - FINAL blocked while any unresolved CHALLENGE exists.
// Security: CWE-20, CWE-400 (bounded message counts/lengths), CWE-862.
// =============================================================================

package smolswarm

import (
	"errors"
	"fmt"
	"strings"
)

const MaxMessages = 256

type MsgKind string

const (
	KindPlan       MsgKind = "PLAN"
	KindClaim      MsgKind = "CLAIM"
	KindVerify     MsgKind = "VERIFY"
	KindChallenge  MsgKind = "CHALLENGE"
	KindSynthesize MsgKind = "SYNTHESIZE"
	KindFinal      MsgKind = "FINAL"
)

type Message struct {
	ID            string  `json:"id"`
	ParentID      string  `json:"parent_id,omitempty"`
	ActorID       string  `json:"actor_id"`
	ModelFamily   string  `json:"model_family"`
	Kind          MsgKind `json:"kind"`
	EvidenceHash  string  `json:"evidence_hash,omitempty"`
	Deterministic bool    `json:"deterministic_check,omitempty"`
	ResolvedBy    string  `json:"resolved_by,omitempty"`
}

type ValidationReport struct {
	Valid                bool `json:"valid"`
	VerifiedClaims       int  `json:"verified_claims"`
	UnresolvedChallenges int  `json:"unresolved_challenges"`
	DistinctActors       int  `json:"distinct_actors"`
}

func ValidateBoard(msgs []Message) (ValidationReport, error) {
	if len(msgs) == 0 || len(msgs) > MaxMessages {
		return ValidationReport{}, fmt.Errorf("messages length must be in 1..%d", MaxMessages)
	}
	byID := make(map[string]Message, len(msgs))
	actors := make(map[string]struct{})
	verified := 0
	unresolved := 0
	hasFinal := false

	for _, m := range msgs {
		if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.ActorID) == "" || strings.TrimSpace(m.ModelFamily) == "" {
			return ValidationReport{}, errors.New("id, actor_id, and model_family are required on every message")
		}
		if _, dup := byID[m.ID]; dup {
			return ValidationReport{}, fmt.Errorf("duplicate message id %q", m.ID)
		}
		actors[m.ActorID] = struct{}{}

		switch m.Kind {
		case KindPlan, KindClaim, KindSynthesize:
		case KindVerify:
			parent, ok := byID[m.ParentID]
			if !ok || parent.Kind != KindClaim {
				return ValidationReport{}, fmt.Errorf("VERIFY %q must reference a prior CLAIM", m.ID)
			}
			if parent.ActorID == m.ActorID {
				return ValidationReport{}, fmt.Errorf("VERIFY %q must be authored by an actor distinct from CLAIM %q", m.ID, parent.ID)
			}
			if len(strings.TrimSpace(m.EvidenceHash)) < 8 {
				return ValidationReport{}, fmt.Errorf("VERIFY %q requires evidence_hash (independent check)", m.ID)
			}
			verified++
		case KindChallenge:
			parent, ok := byID[m.ParentID]
			if !ok || (parent.Kind != KindClaim && parent.Kind != KindVerify) {
				return ValidationReport{}, fmt.Errorf("CHALLENGE %q must reference a prior CLAIM or VERIFY", m.ID)
			}
			if !m.Deterministic && strings.EqualFold(parent.ModelFamily, m.ModelFamily) {
				return ValidationReport{}, fmt.Errorf("CHALLENGE %q requires deterministic_check=true or a rival model_family", m.ID)
			}
			if strings.TrimSpace(m.ResolvedBy) == "" {
				unresolved++
			}
		case KindFinal:
			hasFinal = true
		default:
			return ValidationReport{}, fmt.Errorf("unknown message kind %q", m.Kind)
		}
		byID[m.ID] = m
	}

	if hasFinal && unresolved > 0 {
		return ValidationReport{}, errors.New("FINAL message rejected while unresolved CHALLENGE entries remain")
	}
	if hasFinal && verified == 0 {
		return ValidationReport{}, errors.New("FINAL message requires at least one independent VERIFY")
	}
	return ValidationReport{
		Valid:                true,
		VerifiedClaims:       verified,
		UnresolvedChallenges: unresolved,
		DistinctActors:       len(actors),
	}, nil
}
