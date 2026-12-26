package gateway

// federation_boards.go — NR-11 step 2: shared task boards over the federation link (brainstorm/07 L3 and TN-3,
// "shared roadmaps (opt-in)"). Two Dev-Orchestrator gateways in one federation work from the same board: each keeps
// its own CRDT replica (fabric_boards.go), and after a heartbeat the member exchanges its shared boards with the
// hub, which merges them into its own replica and answers with the merged state. Every member converges on the
// hub's state within one exchange, and a claim race resolves the same way on every replica (later HLC wins).
//
//	member (GATEWAY_FABRIC_BOARDS=shared)          hub (GATEWAY_FABRIC_BOARDS=shared, feature boards_v1)
//	POST /v1/member/boards {boards: [{name, digest, envelope?}]}   at most every 15 s, at most 8 boards
//	  <- 200 {boards: [{name, digest, envelope?}]}   envelope only when the other side's digest differs
//
// An envelope is a syncfabric.Envelope (writer, seq, topic "board/<name>", payload = the encoded board, Ed25519
// signature over the domain-separated bytes). The member signs with its federation key and the hub checks it
// against the key in its member file; the hub signs its answer with the hub key and the member checks it against
// the pinned hub keys.
//
// Security: off unless both sides choose shared (deny by default); only boards an admin marked shared leave a
// gateway (NIST AC-4, CWE-359); only approved members at trust "trusted" take part, since a board steers work
// (NIST AC-3, AC-6); signatures and per-writer sequence numbers on every board in both directions (CWE-345,
// CWE-347, CWE-294); one call per member per 5 s, 8 boards a call, 256 KiB per board, 64 boards on the hub
// (CWE-400, CWE-770); each incoming board passes syncfabric.MergeChecked (allow-lists, caps, no far-future
// stamps). Board text stays data; only counts are logged (CWE-117, CWE-532). Dependencies: internal/syncfabric,
// Go standard library.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/syncfabric"
)

const (
	fedBoardsFeature = "boards_v1"
	fedBoardsEvery   = 15 * time.Second
	hubBoardsMinGap  = 5 * time.Second
	maxBoardsPerCall = 8
	fedBoardsMaxBody = 3 << 20 // 8 boards of 256 KiB in base64 plus framing
	boardTopicPrefix = "board/"
)

// boardEnvWire is an envelope on the wire: payload in standard base64, signature in hex.
type boardEnvWire struct {
	Writer  string `json:"writer"`
	Seq     uint64 `json:"seq"`
	Topic   string `json:"topic"`
	Payload string `json:"payload_b64"`
	Sig     string `json:"sig_hex"`
}

// boardItemWire is one board in a request or an answer.
type boardItemWire struct {
	Name     string        `json:"name"`
	Digest   string        `json:"digest"`
	Envelope *boardEnvWire `json:"envelope,omitempty"`
}

// sealBoard encodes b and signs it as writer with priv.
func sealBoard(b *syncfabric.Board, name, writer string, seq uint64, priv ed25519.PrivateKey) (*boardEnvWire, error) {
	raw, err := b.Encode()
	if err != nil {
		return nil, err
	}
	e := &syncfabric.Envelope{Writer: writer, Seq: seq, Topic: boardTopicPrefix + name, Payload: raw}
	if err := syncfabric.Seal(e, priv); err != nil {
		return nil, err
	}
	return &boardEnvWire{Writer: e.Writer, Seq: e.Seq, Topic: e.Topic, Payload: base64.StdEncoding.EncodeToString(raw),
		Sig: hex.EncodeToString(e.Sig)}, nil
}

// openBoard checks w (writer, topic, signature by one of keys) and returns the decoded board.
//
// SECURITY: the writer and topic must be exactly the expected ones, so a member cannot speak for another member or
// move a board to another name (CWE-345); the payload is bounded before decoding (CWE-400).
func openBoard(w *boardEnvWire, name, writer string, keys []ed25519.PublicKey) (*syncfabric.Board, uint64, bool) {
	if w == nil || w.Writer != writer || w.Topic != boardTopicPrefix+name || w.Seq == 0 ||
		len(w.Payload) > base64.StdEncoding.EncodedLen(syncfabric.MaxBoardBytes) {
		return nil, 0, false
	}
	raw, err1 := base64.StdEncoding.Strict().DecodeString(w.Payload)
	sig, err2 := hex.DecodeString(w.Sig)
	if err1 != nil || err2 != nil {
		return nil, 0, false
	}
	e := &syncfabric.Envelope{Writer: w.Writer, Seq: w.Seq, Topic: w.Topic, Payload: raw, Sig: sig}
	signed := false
	for _, k := range keys {
		if syncfabric.Open(e, k) == nil {
			signed = true
			break
		}
	}
	if !signed {
		return nil, 0, false
	}
	b, err := syncfabric.DecodeBoard(raw)
	if err != nil {
		return nil, 0, false
	}
	return b, w.Seq, true
}

// nextSeq returns a sequence number above last that also stays above earlier runs (wall milliseconds).
func nextSeq(last uint64) uint64 {
	return max(last+1, uint64(time.Now().UnixMilli()))
}

// parseBoardItems reads the closed {boards: [...]} shape with unique, allow-listed names.
func parseBoardItems(raw []byte) ([]boardItemWire, bool) {
	var body struct {
		Boards []boardItemWire `json:"boards"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // SECURITY: closed shape in both directions (CWE-20)
	if dec.Decode(&body) != nil || dec.More() || len(body.Boards) > maxBoardsPerCall {
		return nil, false
	}
	seen := map[string]bool{}
	for _, it := range body.Boards {
		if !boardNameRe.MatchString(it.Name) || seen[it.Name] || len(it.Digest) > 64 {
			return nil, false
		}
		seen[it.Name] = true
	}
	return body.Boards, true
}

// ---- hub: POST /v1/member/boards

// hubBoardFeatures adds boards_v1 to the hello features when this hub shares boards.
func (h *fedHub) hubBoardFeatures(features []string) []string {
	if h.g.boardsShared() && h.g.fabricBoards() != nil {
		return append(features, fedBoardsFeature)
	}
	return features
}

// boards merges a member's shared boards into the hub's replicas and answers with the merged state.
//
// SECURITY: live session, approved member at trust "trusted" (NIST AC-3, AC-6); one call per 5 s (CWE-770); each
// envelope must be the member's own, newer than its last, and signed by the key in the member file (CWE-345,
// CWE-294); a hub board that its admin did not share is never sent or changed (NIST AC-4).
func (h *fedHub) boards(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	s := h.g.fabricBoards()
	if !h.g.boardsShared() || s == nil || s.loadErr != nil {
		return newErr(403, "this hub does not share boards", "boards_off")
	}
	r.Body = http.MaxBytesReader(w, r.Body, fedBoardsMaxBody)
	raw, err := io.ReadAll(r.Body) // SECURITY: streaming cap above (CWE-770)
	if err != nil {
		return newErr(413, "request too large", "request_too_large")
	}
	items, ok := parseBoardItems(raw)
	if !ok {
		return newErr(400, "invalid board list", "invalid_request")
	}
	h.mu.Lock()
	mem, known := h.members[l.memberID]
	h.mu.Unlock()
	if !known || mem.Status != "approved" || mem.Trust != "trusted" {
		return newErr(403, "only approved members at trust trusted share boards", "not_trusted")
	}
	pubRaw, err := hex.DecodeString(mem.PublicKeyHex)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return newErr(403, "the member key is not usable", "not_trusted")
	}
	pub := ed25519.PublicKey(pubRaw)

	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if last := s.memberCall[l.memberID]; !last.IsZero() && now.Sub(last) < hubBoardsMinGap {
		e := newErr(429, "boards are exchanged at most every 5 seconds", "rate_limit_exceeded")
		e.retry = math.Ceil((hubBoardsMinGap - now.Sub(last)).Seconds())
		return e
	}
	s.memberCall[l.memberID] = now
	maxWall := now.UnixMilli() + boardClockDrift
	out := make([]boardItemWire, 0, len(items))
	merged, refused, changed := 0, 0, false
	for _, it := range items {
		fb := s.boards[it.Name]
		if fb != nil && !fb.Shared {
			refused++ // SECURITY: the hub's own unshared board stays private (CWE-359)
			continue
		}
		if it.Envelope != nil {
			in, seq, okEnv := openBoard(it.Envelope, it.Name, l.memberID, []ed25519.PublicKey{pub})
			if !okEnv || seq <= s.memberSeq[l.memberID] {
				refused++
				continue
			}
			s.memberSeq[l.memberID] = seq
			if fb == nil {
				if len(s.boards) >= maxFabricBoards {
					refused++
					continue
				}
				fb = &fabricBoard{B: syncfabric.NewBoard(), Shared: true, Remote: true}
				s.boards[it.Name] = fb
			}
			before := fb.B.Digest()
			trial := cloneBoard(fb.B)
			trial.MergeChecked(in, maxWall)
			if _, err := trial.Encode(); err != nil {
				refused++ // the union would break the size cap: keep the hub's state
				continue
			}
			fb.B = trial
			if fb.B.Digest() != before {
				fb.Updated, changed = now.Unix(), true
			}
			merged++
		}
		if fb == nil {
			out = append(out, boardItemWire{Name: it.Name}) // not on the hub yet and nothing sent
			continue
		}
		fb.LastSync = now.Unix()
		item := boardItemWire{Name: it.Name, Digest: fb.B.Digest()}
		if item.Digest != it.Digest {
			s.outSeq = nextSeq(s.outSeq)
			env, err := sealBoard(fb.B, it.Name, h.hubID, s.outSeq, h.priv)
			if err != nil {
				refused++
				continue
			}
			item.Envelope = env
		}
		out = append(out, item)
	}
	s.syncs++
	if changed {
		_ = s.saveLocked() // a failed save keeps the boards in memory; members push them again
	}
	if merged > 0 || refused > 0 {
		h.audit("boards_synced", l.memberID, Map{"merged": merged, "refused": refused, "boards": len(items)})
	}
	send(w, 200, Map{"boards": out}, nil)
	return nil
}

// ---- member: after each heartbeat

// syncBoards exchanges this gateway's shared boards with the hub, at most every fedBoardsEvery. A hub without the
// feature, or one that says it does not share boards, is not asked again in this session.
//
// SECURITY: opt-in on both sides; only boards marked shared are sent; the hub's answer is accepted only for boards
// this call sent, signed by a pinned hub key with a sequence above the last one this session (CWE-345, CWE-294).
func (m *fedMember) syncBoards(ctx context.Context, tok string) {
	s := m.g.fabricBoards()
	if !m.g.boardsShared() || s == nil || s.loadErr != nil {
		return
	}
	m.mu.Lock()
	hubOn, hubID := m.hubBoards, m.hubID
	m.mu.Unlock()
	now := time.Now()
	s.mu.Lock()
	if !hubOn || s.offSess == tok || now.Before(s.nextSync) {
		s.mu.Unlock()
		return
	}
	s.nextSync = now.Add(fedBoardsEvery)
	if s.hubSess != tok {
		s.hubSess, s.hubSeq = tok, 0
	}
	names := make([]string, 0, len(s.boards))
	for name, fb := range s.boards {
		if fb.Shared {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > maxBoardsPerCall {
		// Rotate a window of maxBoardsPerCall names through the sorted list, so every shared board syncs within
		// ceil(n/8) calls while each call stays within the hub's per-call cap (CWE-770).
		start := s.rotate % len(names)
		s.rotate = (start + maxBoardsPerCall) % len(names)
		win := make([]string, 0, maxBoardsPerCall)
		for i := 0; i < maxBoardsPerCall; i++ {
			win = append(win, names[(start+i)%len(names)])
		}
		names = win
	}
	items := make([]boardItemWire, 0, len(names))
	for _, name := range names {
		fb := s.boards[name]
		it := boardItemWire{Name: name, Digest: fb.B.Digest()}
		if it.Digest != fb.HubDigest {
			s.seq = nextSeq(s.seq)
			if env, err := sealBoard(fb.B, name, m.memberID, s.seq, m.priv); err == nil {
				it.Envelope = env
			}
		}
		items = append(items, it)
	}
	s.mu.Unlock()
	if len(items) == 0 {
		return
	}
	st, data, err := m.call(ctx, "/v1/member/boards", tok, Map{"boards": items}, fedBoardsMaxBody)
	if err != nil {
		return // the heartbeat path reports link errors
	}
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &refusal)
	if st == 404 || (st == 403 && refusal.Error.Code == "boards_off") {
		s.mu.Lock()
		s.offSess = tok
		s.mu.Unlock()
		m.audit("boards_unavailable", "", "", Map{"code": "hub_does_not_share_boards"})
		return
	}
	if st != 200 {
		s.mu.Lock()
		s.refusals++
		s.mu.Unlock()
		return
	}
	ans, ok := parseBoardItems(data)
	if !ok {
		s.mu.Lock()
		s.refusals++
		s.mu.Unlock()
		return
	}
	keys := []ed25519.PublicKey{}
	if v := m.hubVerifier(); v != nil {
		keys = v.Keys()
	}
	maxWall := time.Now().UnixMilli() + boardClockDrift
	s.mu.Lock()
	defer s.mu.Unlock()
	merged, refused := 0, 0
	for _, it := range ans {
		fb := s.boards[it.Name]
		if fb == nil || !fb.Shared || !slices.Contains(names, it.Name) {
			refused++ // SECURITY: only boards this call sent (CWE-345)
			continue
		}
		if it.Envelope != nil {
			in, seq, okEnv := openBoard(it.Envelope, it.Name, hubID, keys)
			if !okEnv || seq <= s.hubSeq {
				refused++
				continue
			}
			s.hubSeq = seq
			trial := cloneBoard(fb.B)
			trial.MergeChecked(in, maxWall)
			if _, err := trial.Encode(); err != nil {
				refused++
				continue
			}
			if trial.Digest() != fb.B.Digest() {
				fb.Updated = time.Now().Unix()
			}
			fb.B = trial
			merged++
		}
		fb.HubDigest, fb.LastSync = it.Digest, time.Now().Unix()
	}
	s.syncs++
	s.refusals += int64(refused)
	_ = s.saveLocked()
	if merged > 0 || refused > 0 {
		m.audit("boards_synced", "", "", Map{"merged": merged, "refused": refused})
	}
}
