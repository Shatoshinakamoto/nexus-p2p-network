// subthread_sync.go - P2P-ORCH-03: Peer-to-peer subthread messaging and deterministic Sync & Merge reconciliation.
// Status (read 2026-12-26): only tests call this file. No route or background job of the gateway uses it yet, so its limits
// protect nothing until a caller is added.
package gateway

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// SubthreadMessage is posted by an orchestrator or subthread on the shared board.
type SubthreadMessage struct {
	ID             string `json:"id"`
	ParentThreadID string `json:"parent_thread_id"`
	FromSubthread  string `json:"from_subthread"`
	ToSubthread    string `json:"to_subthread,omitempty"` // empty = broadcast to parent board
	Kind           string `json:"kind"`                   // status | question | answer | conflict
	Text           string `json:"text"`
	AtUnixMs       int64  `json:"at_unix_ms"`
}

// PostMessage records a subthread board message after validating required fields.
func (b *SubthreadBoard) PostMessage(msg SubthreadMessage) error {
	if strings.TrimSpace(msg.ParentThreadID) == "" || strings.TrimSpace(msg.FromSubthread) == "" {
		return errors.New("parent_thread_id and from_subthread are required")
	}
	if strings.TrimSpace(msg.Text) == "" {
		return errors.New("message text is required")
	}
	if msg.AtUnixMs == 0 {
		msg.AtUnixMs = time.Now().UnixMilli()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.messages == nil {
		b.messages = make(map[string][]SubthreadMessage)
	}
	b.messages[msg.ParentThreadID] = append(b.messages[msg.ParentThreadID], msg)
	return nil
}

// MessagesForParent returns a copy of all board messages for one orchestrator thread.
func (b *SubthreadBoard) MessagesForParent(parentThreadID string) []SubthreadMessage {
	b.mu.Lock()
	defer b.mu.Unlock()
	src := b.messages[parentThreadID]
	out := make([]SubthreadMessage, len(src))
	copy(out, src)
	return out
}

// SyncConflict records a file path modified by more than one parallel subthread.
type SyncConflict struct {
	Path         string   `json:"path"`
	SubthreadIDs []string `json:"subthread_ids"`
}

// SubthreadSyncReport summarizes a deterministic Sync & Merge pass over completed subthreads.
type SubthreadSyncReport struct {
	CleanSubthreads []string       `json:"clean_subthreads"`
	Conflicts       []SyncConflict `json:"conflicts"`
	ReadyToMerge    bool           `json:"ready_to_merge"`
}

func extractDiffPaths(patch string) []string {
	seen := make(map[string]struct{})
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "diff --git "):
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				p := strings.TrimPrefix(fields[2], "a/")
				if p != "" {
					seen[p] = struct{}{}
				}
			}
		case strings.HasPrefix(line, "+++ b/"):
			p := strings.TrimPrefix(line, "+++ b/")
			if p != "" && p != "/dev/null" {
				seen[p] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ReconcileSubthreads deterministically detects overlapping file edits across completed subthreads.
func ReconcileSubthreads(results []SubthreadDispatchResult) SubthreadSyncReport {
	pathOwners := make(map[string][]string)
	completed := make([]SubthreadDispatchResult, 0, len(results))
	for _, r := range results {
		if r.Status != "completed" {
			continue
		}
		completed = append(completed, r)
		for _, p := range extractDiffPaths(r.DiffPatch) {
			pathOwners[p] = append(pathOwners[p], r.SubthreadID)
		}
	}

	conflictedSubs := make(map[string]bool)
	var conflicts []SyncConflict
	for path, owners := range pathOwners {
		if len(owners) > 1 {
			sort.Strings(owners)
			conflicts = append(conflicts, SyncConflict{Path: path, SubthreadIDs: owners})
			for _, id := range owners {
				conflictedSubs[id] = true
			}
		}
	}
	sort.Slice(conflicts, func(i, j int) bool {
		return conflicts[i].Path < conflicts[j].Path
	})

	var clean []string
	for _, r := range completed {
		if !conflictedSubs[r.SubthreadID] {
			clean = append(clean, r.SubthreadID)
		}
	}
	sort.Strings(clean)

	return SubthreadSyncReport{
		CleanSubthreads: clean,
		Conflicts:       conflicts,
		ReadyToMerge:    len(conflicts) == 0 && len(clean) > 0,
	}
}
