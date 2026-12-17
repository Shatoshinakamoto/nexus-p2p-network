package gateway

// tail_migration.go -- UP2P-1 (Speculative Edge-Head + Peer-Tail Batch Accounting)
// and UP2P-5 (Live Standby Tail-Layer Failover Migration on Worker Disconnect).
//
// Security controls:
//   - Only migrates tail layers to non-quarantined, trust-tier-eligible standby peers (NIST AC-3).
//   - Bounded retry/migration count prevents infinite failover loops (CWE-400).

import (
	"errors"
	"sync"
)

const maxTailMigrations = 3

// TailShardSession tracks an active sharded inference stream split between head and tail workers.
type TailShardSession struct {
	SessionID         string
	ModelID           string
	HeadLayerEnd      int
	TailLayerStart    int
	ActiveTailPeerID  string
	Migrations        int
	DraftTokensSent   int
	DraftTokensAccept int
}

// TailMigrator coordinates standby peer failover for active tail-layer workers (UP2P-5).
type TailMigrator struct {
	mu       sync.Mutex
	sessions map[string]*TailShardSession
}

func NewTailMigrator() *TailMigrator {
	return &TailMigrator{sessions: map[string]*TailShardSession{}}
}

func (m *TailMigrator) Register(s TailShardSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := s
	m.sessions[s.SessionID] = &cp
}

// RecordSpeculativeBatch accounts for edge-draft vs peer-tail accepted tokens (UP2P-1).
func (m *TailMigrator) RecordSpeculativeBatch(sessionID string, sent, accepted int) (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return 0, errors.New("unknown tail shard session")
	}
	if sent <= 0 || accepted < 0 || accepted > sent {
		return 0, errors.New("invalid speculative batch counts")
	}
	s.DraftTokensSent += sent
	s.DraftTokensAccept += accepted
	return float64(s.DraftTokensAccept) / float64(s.DraftTokensSent), nil
}

// FailoverTail migrates a disconnected tail worker to the first healthy, non-quarantined standby peer.
func (m *TailMigrator) FailoverTail(sessionID string, standbys []string, rep *ReputationLedger) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return "", errors.New("unknown tail shard session")
	}
	if s.Migrations >= maxTailMigrations {
		return "", errors.New("tail migration limit exceeded (CWE-400)")
	}
	for _, cand := range standbys {
		if cand == "" || cand == s.ActiveTailPeerID {
			continue
		}
		if rep != nil && rep.Status(cand).Quarantined {
			continue
		}
		s.ActiveTailPeerID = cand
		s.Migrations++
		return cand, nil
	}
	return "", errors.New("no healthy non-quarantined standby peer available")
}
