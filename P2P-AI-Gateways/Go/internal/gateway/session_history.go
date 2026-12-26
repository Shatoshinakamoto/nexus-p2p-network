package gateway

// session_history.go -- PRC-F-07 (Slice E2): bounded message history, for members of the project only,
// for project chat sessions (`POST /v1/sessions/{id}/messages`, `GET /v1/sessions/{id}/messages`).
//
// Security controls:
//   - NIST AC-3 / CWE-639: object-level access checked via ProjectStore.Get; non-members receive
//     404 indistinguishable from missing sessions. Viewers read; editors append.
//   - CWE-20 / CWE-915: strict allow-listed JSON fields (role, content, model, job_id), role
//     allow-list (user, assistant, system, tool), valid UTF-8, and strict query pagination checks.
//   - CWE-400 / CWE-770: hard caps on message size (32 KiB), message count (200), total session
//     history file size (1 MiB), and page limit (200).
//   - CWE-732 / CWE-345: persisted atomically via writeFileAtomic under `<dir>/<pid>.sessions/<sid>.json`
//     (folder mode 0700); purged when the owning project is deleted or purged.
//   - CWE-532: raw message content is never logged.
// Dependencies: Go standard library only.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxSessionMessages         = 200
	maxSessionMessageBytes     = 32 << 10
	maxSessionHistoryBytes     = 1 << 20
	maxSessionMetaFieldBytes   = 128
	defaultSessionHistoryLimit = 50
	maxSessionHistoryLimit     = 200
)

var (
	errSessionHistoryFull     = errors.New("session message history is full")
	errSessionHistoryTooLarge = errors.New("session message history exceeds size limit")
)

// SessionMessage is one persisted message in a project session's history.
type SessionMessage struct {
	Seq       int    `json:"seq"`
	Role      string `json:"role"`
	Content   string `json:"content"`
	Model     string `json:"model,omitempty"`
	JobID     string `json:"job_id,omitempty"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
}

func validSessionRole(role string) bool {
	switch role {
	case "user", "assistant", "system", "tool":
		return true
	default:
		return false
	}
}

func validHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *ProjectStore) sessionHistoryDir(pid string) string {
	return filepath.Join(s.dir, pid+".sessions")
}

func (s *ProjectStore) removeSessionHistory(pid string) {
	if !validHex32(pid) {
		return
	}
	dir := filepath.Join(s.dir, filepath.Base(pid)+".sessions")
	_ = os.RemoveAll(dir) // #nosec G703 -- pid is strictly validated as 32 lowercase hex digits under s.dir
}

func (s *ProjectStore) sessionHistoryPath(pid, sid string) string {
	return filepath.Join(s.sessionHistoryDir(pid), sid+".json")
}

func (s *ProjectStore) loadSessionMessagesLocked(pid, sid string) ([]SessionMessage, error) {
	path := s.sessionHistoryPath(pid, sid)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) > maxSessionHistoryBytes+4096 {
		return nil, errSessionHistoryTooLarge
	}
	var msgs []SessionMessage
	if err := json.Unmarshal(data, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// AppendSessionMessage appends msg to session sid under project pid atomically, assigning a
// monotonic sequence number and enforcing count and byte limits.
func (s *ProjectStore) AppendSessionMessage(pid, sid string, msg SessionMessage) (SessionMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.projects[pid]
	if p == nil || s.sessions[sid] != pid {
		return SessionMessage{}, errProjectNotFound
	}
	msgs, err := s.loadSessionMessagesLocked(pid, sid)
	if err != nil {
		return SessionMessage{}, err
	}
	if len(msgs) >= maxSessionMessages {
		return SessionMessage{}, errSessionHistoryFull
	}
	nextSeq := 1
	if n := len(msgs); n > 0 {
		nextSeq = msgs[n-1].Seq + 1
	}
	msg.Seq = nextSeq
	if msg.CreatedAt == 0 {
		msg.CreatedAt = time.Now().Unix()
	}
	msgs = append(msgs, msg)
	encoded, err := json.Marshal(msgs)
	if err != nil {
		return SessionMessage{}, err
	}
	if len(encoded) > maxSessionHistoryBytes {
		return SessionMessage{}, errSessionHistoryTooLarge
	}
	if err := os.MkdirAll(s.sessionHistoryDir(pid), 0o700); err != nil {
		return SessionMessage{}, err
	}
	if err := writeFileAtomic(s.sessionHistoryPath(pid, sid), encoded); err != nil {
		return SessionMessage{}, err
	}
	return msg, nil
}

// ListSessionMessages returns a bounded page of messages with Seq > after.
func (s *ProjectStore) ListSessionMessages(pid, sid string, after, limit int) ([]SessionMessage, int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.projects[pid]
	if p == nil || s.sessions[sid] != pid {
		return nil, 0, false, errProjectNotFound
	}
	if after < 0 {
		after = 0
	}
	if limit <= 0 || limit > maxSessionHistoryLimit {
		limit = defaultSessionHistoryLimit
	}
	msgs, err := s.loadSessionMessagesLocked(pid, sid)
	if err != nil {
		return nil, 0, false, err
	}
	out := make([]SessionMessage, 0, min(limit, len(msgs)))
	hasMore := false
	nextAfter := after
	for _, m := range msgs {
		if m.Seq <= after {
			continue
		}
		if len(out) == limit {
			hasMore = true
			break
		}
		out = append(out, m)
		nextAfter = m.Seq
	}
	return out, nextAfter, hasMore, nil
}

func (g *Gateway) handleSessionMessages(w http.ResponseWriter, r *http.Request, k *APIKey, sid string) *apiErr {
	pid := g.projects.SessionProject(sid)
	if pid == "" {
		return newErr(404, "session not found", "not_found")
	}
	_, role, err := g.projects.Get(k.ID, pid)
	if err != nil {
		return newErr(404, "session not found", "not_found")
	}
	switch r.Method {
	case http.MethodGet:
		if !roleAtLeast(role, roleViewer) {
			return newErr(404, "session not found", "not_found")
		}
		return g.listSessionMessagesHTTP(w, r, pid, sid)
	case http.MethodPost:
		if !roleAtLeast(role, roleEditor) {
			return newErr(403, "editor role required", "forbidden")
		}
		return g.appendSessionMessageHTTP(w, r, k, pid, sid)
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
}

func (g *Gateway) appendSessionMessageHTTP(w http.ResponseWriter, r *http.Request, k *APIKey, pid, sid string) *apiErr {
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(maxSessionMessageBytes)+4096+1))
	if err != nil {
		return newErr(400, "invalid request body", "invalid_request")
	}
	if len(raw) > maxSessionMessageBytes+4096 {
		return newErr(413, "message body too large", "payload_too_large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req struct {
		Role    string `json:"role"`
		Content string `json:"content"`
		Model   string `json:"model,omitempty"`
		JobID   string `json:"job_id,omitempty"`
	}
	if err := dec.Decode(&req); err != nil {
		return newErr(400, "invalid session message body", "invalid_request")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return newErr(400, "unexpected trailing data", "invalid_request")
	}
	if !validSessionRole(req.Role) {
		return newErr(400, "invalid message role", "invalid_request")
	}
	if !utf8.ValidString(req.Content) || len(req.Content) > maxSessionMessageBytes {
		return newErr(400, "invalid or oversized message content", "invalid_request")
	}
	if len(req.Model) > maxSessionMetaFieldBytes || strings.ContainsAny(req.Model, "\r\n\x00") ||
		len(req.JobID) > maxSessionMetaFieldBytes || strings.ContainsAny(req.JobID, "\r\n\x00") {
		return newErr(400, "invalid message metadata", "invalid_request")
	}
	saved, err := g.projects.AppendSessionMessage(pid, sid, SessionMessage{
		Role:      req.Role,
		Content:   req.Content,
		Model:     req.Model,
		JobID:     req.JobID,
		CreatedAt: time.Now().Unix(),
		CreatedBy: k.ID,
	})
	if err != nil {
		switch {
		case errors.Is(err, errProjectNotFound):
			return newErr(404, "session not found", "not_found")
		case errors.Is(err, errSessionHistoryFull):
			return newErr(409, "session message history is full", "limit_reached")
		case errors.Is(err, errSessionHistoryTooLarge):
			return newErr(413, "session message history exceeds size limit", "payload_too_large")
		default:
			return newErr(500, "could not store session message", "internal_error")
		}
	}
	send(w, 201, Map{
		"object":     "session.message",
		"session_id": sid,
		"project_id": pid,
		"seq":        saved.Seq,
		"role":       saved.Role,
		"content":    saved.Content,
		"model":      saved.Model,
		"job_id":     saved.JobID,
		"created_at": saved.CreatedAt,
		"created_by": saved.CreatedBy,
	}, nil)
	return nil
}

func (g *Gateway) listSessionMessagesHTTP(w http.ResponseWriter, r *http.Request, pid, sid string) *apiErr {
	q := r.URL.Query()
	after := 0
	if raw := q.Get("after"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return newErr(400, "invalid after cursor", "invalid_request")
		}
		after = v
	}
	limit := defaultSessionHistoryLimit
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > maxSessionHistoryLimit {
			return newErr(400, "invalid limit", "invalid_request")
		}
		limit = v
	}
	msgs, nextAfter, hasMore, err := g.projects.ListSessionMessages(pid, sid, after, limit)
	if err != nil {
		if errors.Is(err, errProjectNotFound) {
			return newErr(404, "session not found", "not_found")
		}
		return newErr(500, "could not read session history", "internal_error")
	}
	return ok(w, Map{
		"object":     "list",
		"session_id": sid,
		"project_id": pid,
		"data":       msgs,
		"next_after": nextAfter,
		"has_more":   hasMore,
	})
}
