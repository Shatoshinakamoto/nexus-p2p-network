package gateway

// foreman_boards.go — NR-11 step 3: a foreman grant can work one task of a CRDT board (brainstorm/07 TN-3). The
// grant claims the task when it is issued (assignee = <grant id>@<board writer id>, status = doing, grant = the grant id) and
// records the outcome when the tools node reports: done keeps the claim, failed / stopped / budget and a revoke
// release it (assignee cleared, status open) so another orchestrator may claim it. On a shared board the claim and
// the outcome reach the other gateways through the hub (federation_boards.go), so two Dev-Orchestrators do not
// start the same task; a claim race settles on one winner within one exchange.
//
// Request: POST /v1/foreman/grants {..., "board_task": {"board": "<name>", "task": "<id>"}}.
//
// Security: board tasks are for admin keys only, since boards are admin data (NIST AC-3); the board and task must
// exist and the task must be unclaimed or held by one of this gateway's ended grants (409 task_claimed), so a grant never
// takes work another orchestrator holds (NIST AC-4); the claim is made only if the holder is still the one that was checked
// (CWE-367), and a grant changes the task only while the board still names that grant as the holder (CWE-863); the node's summary is NOT copied to the board: it is model text and would carry prompt injection to
// every gateway sharing the board (OWASP LLM01) — only the fixed status word is written. Dependencies: none beyond
// fabric_boards.go.

import (
	"strings"
	"time"
)

// boardTaskRef names the board task a grant works.
type boardTaskRef struct {
	Board string `json:"board"`
	Task  string `json:"task"`
	// seen is the holder that foremanBoardTask found and allowed; the claim is refused when it changed since.
	seen string
}

// foremanBoardTask reads the optional board_task field and checks the task can be claimed. nil, nil when absent.
func (g *Gateway) foremanBoardTask(b Map, k *APIKey) (*boardTaskRef, *apiErr) {
	v, has := b["board_task"]
	if !has {
		return nil, nil
	}
	m, okM := v.(map[string]any)
	if !okM || len(m) != 2 {
		return nil, newErr(400, "board_task must be {board, task}", "invalid_request")
	}
	ref := &boardTaskRef{}
	ref.Board, _ = m["board"].(string)
	ref.Task, _ = m["task"].(string)
	if !boardNameRe.MatchString(ref.Board) || !boardWhoRe.MatchString(ref.Task) {
		return nil, newErr(400, "board_task must be {board, task}", "invalid_request")
	}
	if k.Role != "admin" {
		return nil, newErr(403, "board tasks need an admin key", "forbidden") // SECURITY: boards are admin data
	}
	s := g.fabricBoards()
	if s == nil || s.loadErr != nil {
		return nil, newErr(404, "task boards are off on this gateway", "not_found")
	}
	s.mu.Lock()
	fb := s.boards[ref.Board]
	if fb == nil || !fb.B.Tasks.Contains(ref.Task) {
		s.mu.Unlock()
		return nil, newErr(404, "no such board task", "not_found")
	}
	holder, writer := fb.B.Get(ref.Task, "assignee"), s.writer
	s.mu.Unlock()
	// The board lock is released before the grant book is read: the report path takes them in the other order.
	if holder != "" && !g.staleBoardClaim(holder, writer) {
		return nil, newErr(409, "the task is already claimed", "task_claimed")
	}
	ref.seen = holder
	return ref, nil
}

// staleBoardClaim reports whether holder is a claim by one of THIS gateway's grants that has ended without a report
// (expired, revoked or forgotten). Claims by people or by other gateways' grants are never treated as stale here.
func (g *Gateway) staleBoardClaim(holder, writer string) bool {
	id, ok := strings.CutSuffix(holder, "@"+writer)
	if !ok || !foremanGrantRe.MatchString(id) {
		return false
	}
	foremen.mu.Lock()
	defer foremen.mu.Unlock()
	fg := foremen.grants[id]
	return fg == nil || fg.Revoked || !time.Now().Before(fg.Expires)
}

// boardClaimID is the assignee a grant writes: its id and this replica's writer id, so the owning gateway can tell
// its own ended grants from claims made elsewhere.
func (g *Gateway) boardClaimID(fg *foremanGrant) string {
	if s := g.fabricBoards(); s != nil {
		return fg.ID + "@" + s.writer
	}
	return fg.ID
}

// foremanBoardWrite sets fields of the grant's task if its holder is still the given one, and reports whether it wrote.
// False when boards or the task went away, or when somebody else holds the task now.
//
// Security: on a shared board another gateway's claim can replace ours at an exchange. Without this check the grant that
// lost could free or finish the winner's task, and a third grant would start work that is still running (CWE-863, NIST
// AC-4). Check and write happen under one lock (CWE-367).
func (g *Gateway) foremanBoardWrite(fg *foremanGrant, holder string, fields [][2]string) bool {
	if fg == nil || fg.BoardTask == nil {
		return false
	}
	s := g.fabricBoards()
	if s == nil || s.loadErr != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fb := s.boards[fg.BoardTask.Board]
	if fb == nil || !fb.B.Tasks.Contains(fg.BoardTask.Task) {
		return false
	}
	if fb.B.Get(fg.BoardTask.Task, "assignee") != holder {
		return false // SECURITY: not this grant's task (any more)
	}
	for _, f := range fields {
		fb.B.Set(fg.BoardTask.Task, f[0], f[1], s.clock.Now())
	}
	fb.Updated = time.Now().Unix()
	_ = s.saveLocked()
	return true
}

// foremanBoardClaim marks the task as taken by the grant. False when somebody took the task since it was checked; a grant
// without a board task has nothing to claim and gets true. The grant must be in the grant book already, or its claim would
// look like one of an ended grant (staleBoardClaim).
func (g *Gateway) foremanBoardClaim(fg *foremanGrant) bool {
	if fg.BoardTask == nil {
		return true
	}
	return g.foremanBoardWrite(fg, fg.BoardTask.seen, [][2]string{{"assignee", g.boardClaimID(fg)}, {"status", "doing"}, {"grant", fg.ID}})
}

// foremanBoardUnclaim gives the task back when the grant could not be started: nothing ran, so there is no result.
func (g *Gateway) foremanBoardUnclaim(fg *foremanGrant) {
	g.foremanBoardWrite(fg, g.boardClaimID(fg), [][2]string{{"status", "open"}, {"assignee", ""}})
}

// foremanBoardResult records the node's outcome; anything but done releases the task. A grant that no longer holds the
// task changes nothing.
func (g *Gateway) foremanBoardResult(fg *foremanGrant, status string) {
	if status == "done" {
		g.foremanBoardWrite(fg, g.boardClaimID(fg), [][2]string{{"status", "done"}})
		return
	}
	g.foremanBoardWrite(fg, g.boardClaimID(fg), [][2]string{{"status", "open"}, {"assignee", ""}, {"last_result", status}})
}
