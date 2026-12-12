package gateway

// plan_sign.go -- gateway-signed execution plans for the distributed (layer-sharded) runtime.
//
// Purpose: the C++ runtime (P2P-AI-Distributed/CPP) splits one model across several
// machines. Each stage worker serves only a plan that a gateway it trusts has signed: the plan
// names the model by SHA-256 digest, each stage's peer id, device and layer range, a session
// id, a validity window and a nonce (ADR-005/006 in that tree). Until now no gateway could
// produce such a plan, so the head-side driver (REQUIREMENTS R-007) had nothing to run. This
// file adds:
//   - ExecutionPlan with canonicalBytes and encode, byte-identical to the C++
//     canonical_bytes() / encode_plan() ("P2PGPU-PLAN-V1"); a shared test vector in
//     P2P-AI-Distributed/CPP/protocol/examples/plan-v1.txt is checked by both sides;
//   - a planSigner holding a dedicated Ed25519 key (GATEWAY_PLAN_KEY_FILE), separate from the
//     node-command key (GATEWAY_NODE_KEY_FILE);
//   - the admin endpoints POST /v1/admin/plans (sign a plan) and GET /v1/admin/plans/key
//     (the public key and a ready trust-file line for workers).
//
// Inputs / trust boundaries: the request body comes from an admin key holder over the API
// port. It is still validated field by field with allow-lists, so a mistake cannot produce a
// plan the workers would parse differently from what the admin meant. The output is public:
// a plan is an authorization, not a secret, and it is bound to its peers, session, model
// digest, nonce and expiry.
//
// Security controls:
//   - CWE-347 / CWE-345: the signature covers every field through one length-prefixed,
//     domain-separated encoding (tag "P2PGPU-PLAN-V1"); after signing, the gateway verifies
//     its own signature and re-checks the structure before answering (fail closed).
//   - NIST SP 800-57 Part 1 section 5.2 (key usage): the plan key must differ from the node
//     command key, both by path and by value, so one key never signs two kinds of message.
//   - CWE-294 (replay): every plan gets a fresh random plan id, session id and 16-byte nonce
//     from crypto/rand, and a short lifetime (default 600 s, at most 3600 s, the workers'
//     max_plan_ttl_s); workers keep a replay ledger keyed by gateway, plan id and nonce.
//   - CWE-20 / ASVS V5.1: model name, digest, peer ids, device index, layer ranges and TTL are
//     allow-listed; stages must tile [0, layer_count) with no gap or overlap, peer ids must be
//     unique, and unknown JSON fields are refused.
//   - CWE-306 / NIST AC-3, AC-6: admin key only; 404 when plan signing is not configured.
//   - NIST AU-2, AU-12: each signed plan is logged with the admin key id, plan id, model
//     digest, peers and expiry (never key material).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/rand, crypto/sha256,
// encoding/binary). Ed25519 is approved in FIPS 186-5; with GODEBUG=fips140=on it comes from
// the Go Cryptographic Module (check its CMVP status before relying on it for FIPS).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits shared with the C++ runtime (execution_plan.hpp, stage_protocol.cpp). Keep in step.
const (
	planTag          = "P2PGPU-PLAN-V1" // domain separation tag (CWE-347)
	planMaxLayers    = 4096             // kMaxLayers
	planMaxStages    = 64               // kMaxStages
	planMaxIDLen     = 128              // kMaxIdLen
	planMaxNameLen   = 256              // decode_plan reads the name with a 2*kMaxIdLen bound
	planMaxBytes     = 16 * 1024        // kMaxPlanBytes: the Open frame bound
	planSigLen       = ed25519.SignatureSize
	planMinStages    = 2    // a distributed plan has at least a head and a tail
	planMaxDevice    = 1023 // sanity bound; the worker checks against its real device count
	planDefaultTTL   = 600
	planMinTTL       = 30
	planMaxTTL       = 3600 // WorkerPolicy.max_plan_ttl_s default; a longer plan is refused there
	planRequestLimit = 64 * 1024
)

var (
	// planIDRe is the worker's --peer-id / --trusted-gateway syntax.
	planIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	// planModelNameRe covers Ollama-style names (llama3.2:1b, hf.co/org/model:Q4_K_M). The name
	// is metadata only; the digest is what workers authorize (ADR-005).
	planModelNameRe = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{1,256}$`)
	planDigestRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// PlanModel identifies the model of a plan. Digest (SHA-256 of the GGUF file, 64 lowercase
// hex) is the integrity identifier; Name is only a label.
type PlanModel struct {
	Name       string `json:"name"`
	Digest     string `json:"digest"`
	LayerCount uint32 `json:"layer_count"`
}

// PlanStage assigns layers [LayerBegin, LayerEnd) to device DeviceIndex of peer PeerID.
type PlanStage struct {
	Index       uint16 `json:"index"`
	PeerID      string `json:"peer_id"`
	DeviceIndex uint32 `json:"device_index"`
	LayerBegin  uint32 `json:"layer_begin"`
	LayerEnd    uint32 `json:"layer_end"`
}

// ExecutionPlan mirrors p2pgpu::ExecutionPlan. Signature covers canonicalBytes() only.
type ExecutionPlan struct {
	PlanID, SessionID   uint64
	Model               PlanModel
	Stages              []PlanStage
	GatewayID           string
	IssuedAt, ExpiresAt int64 // unix seconds
	Nonce               [16]byte
	Signature           []byte
}

// putStr appends a u32 big-endian length and the bytes (C++ put_str).
func putStr(b *bytes.Buffer, s string) {
	_ = binary.Write(b, binary.BigEndian, uint32(len(s)))
	b.WriteString(s)
}

// canonicalBytes is the signed encoding, byte for byte the C++ canonical_bytes():
// str tag, u64 plan_id, u64 session_id, str name, str digest, u32 layer_count, str gateway_id,
// u64 issued, u64 expires, 16 nonce bytes, u32 stage count, then per stage u16 index,
// str peer_id, u32 device, u32 begin, u32 end. Every integer is big-endian and every string
// is length-prefixed, so two different plans can never share an encoding (CWE-347).
func (p *ExecutionPlan) canonicalBytes() []byte {
	var b bytes.Buffer
	putStr(&b, planTag)
	_ = binary.Write(&b, binary.BigEndian, p.PlanID)
	_ = binary.Write(&b, binary.BigEndian, p.SessionID)
	putStr(&b, p.Model.Name)
	putStr(&b, p.Model.Digest)
	_ = binary.Write(&b, binary.BigEndian, p.Model.LayerCount)
	putStr(&b, p.GatewayID)
	_ = binary.Write(&b, binary.BigEndian, uint64(p.IssuedAt))
	_ = binary.Write(&b, binary.BigEndian, uint64(p.ExpiresAt))
	b.Write(p.Nonce[:])
	_ = binary.Write(&b, binary.BigEndian, uint32(len(p.Stages)))
	for _, s := range p.Stages {
		_ = binary.Write(&b, binary.BigEndian, s.Index)
		putStr(&b, s.PeerID)
		_ = binary.Write(&b, binary.BigEndian, s.DeviceIndex)
		_ = binary.Write(&b, binary.BigEndian, s.LayerBegin)
		_ = binary.Write(&b, binary.BigEndian, s.LayerEnd)
	}
	return b.Bytes()
}

// encode is the wire form (C++ encode_plan): canonicalBytes, u32 signature length, signature.
// This is what a head node sends in its Open frame and what decode_plan accepts.
func (p *ExecutionPlan) encode() []byte {
	c := p.canonicalBytes()
	out := make([]byte, 0, len(c)+4+len(p.Signature))
	out = append(out, c...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.Signature)))
	return append(out, p.Signature...)
}

// validate applies the C++ validate_structure() checks plus the gateway's stricter ones
// (allow-listed ids and names, at least two stages, unique peers, TTL and size bounds), so a
// plan this gateway signs is always one the workers can parse and accept structurally.
//
// Security: CWE-20 (allow-lists); unique peer ids avoid an ambiguous assignment, because a
// worker serves the first stage that names it.
func (p *ExecutionPlan) validate() error {
	m := p.Model
	switch {
	case m.LayerCount == 0 || m.LayerCount > planMaxLayers:
		return fmt.Errorf("model.layer_count must be 1-%d", planMaxLayers)
	case !planDigestRe.MatchString(m.Digest):
		return errors.New("model.digest must be 64 lowercase hex characters (SHA-256 of the GGUF file)")
	case !planModelNameRe.MatchString(m.Name):
		return errors.New("model.name must be 1-256 characters of A-Z a-z 0-9 . _ : / @ + -")
	case len(p.Stages) < planMinStages || len(p.Stages) > planMaxStages:
		return fmt.Errorf("stages must list %d-%d stages", planMinStages, planMaxStages)
	case !planIDRe.MatchString(p.GatewayID):
		return errors.New("gateway id must match [A-Za-z0-9._:-]{1,128}")
	case p.ExpiresAt <= p.IssuedAt || p.IssuedAt <= 0:
		return errors.New("validity window")
	case p.ExpiresAt-p.IssuedAt > planMaxTTL:
		return fmt.Errorf("plan lifetime above %d s", planMaxTTL)
	}
	seen := map[string]bool{}
	next := uint32(0)
	for i, s := range p.Stages {
		switch {
		case int(s.Index) != i:
			return errors.New("stage index")
		case !planIDRe.MatchString(s.PeerID):
			return fmt.Errorf("stages[%d].peer_id must match [A-Za-z0-9._:-]{1,128}", i)
		case seen[s.PeerID]:
			return fmt.Errorf("stages[%d].peer_id is used by an earlier stage", i)
		case s.DeviceIndex > planMaxDevice:
			return fmt.Errorf("stages[%d].device_index must be 0-%d", i, planMaxDevice)
		case s.LayerBegin != next:
			return fmt.Errorf("stages[%d].layer_begin must be %d (stages must cover the layers in order, without gaps or overlap)", i, next)
		case s.LayerEnd <= s.LayerBegin:
			return fmt.Errorf("stages[%d].layer_end must be greater than layer_begin", i)
		}
		seen[s.PeerID] = true
		next = s.LayerEnd
	}
	if next != m.LayerCount {
		return fmt.Errorf("stages end at layer %d but the model has %d layers", next, m.LayerCount)
	}
	if n := len(p.canonicalBytes()) + 4 + planSigLen; n > planMaxBytes {
		return errors.New("plan too large") // unreachable with the limits above; kept as a guard
	}
	return nil
}

// view is the plan as JSON for the admin. plan_id and session_id are decimal strings,
// because JSON numbers above 2^53 lose precision in JavaScript clients.
func (p *ExecutionPlan) view() Map {
	stages := make([]Map, len(p.Stages))
	for i, s := range p.Stages {
		stages[i] = Map{"index": s.Index, "peer_id": s.PeerID, "device_index": s.DeviceIndex,
			"layer_begin": s.LayerBegin, "layer_end": s.LayerEnd}
	}
	return Map{
		"version": planTag, "plan_id": strconv.FormatUint(p.PlanID, 10),
		"session_id": strconv.FormatUint(p.SessionID, 10), "gateway_id": p.GatewayID,
		"model":       Map{"name": p.Model.Name, "digest": p.Model.Digest, "layer_count": p.Model.LayerCount},
		"stages":      stages,
		"issued_at_s": p.IssuedAt, "expires_at_s": p.ExpiresAt,
		"nonce_hex": hex.EncodeToString(p.Nonce[:]), "signature_hex": hex.EncodeToString(p.Signature),
	}
}

// planJournalLine is one record of the append-only plan journal (PLAN_JOURNAL_FILE).
// It is the gateway-side mirror of the worker's PlanLedger line
// ("gateway/plan_id/nonce_hex expires_s"), plus the peers, so a restart can
// report live leases and refuse to double-assign. One line per issued plan, JSON.
// It holds no key material (CWE-312): ids, a digest, peers and expiry only.
type planJournalLine struct {
	PlanID    uint64   `json:"plan_id"`
	SessionID uint64   `json:"session_id"`
	GatewayID string   `json:"gateway_id"`
	ModelName string   `json:"model"`
	ModelDig  string   `json:"model_digest"`
	Peers     []string `json:"peers"`
	IssuedAt  int64    `json:"issued_at_s"`
	ExpiresAt int64    `json:"expires_at_s"`
	NonceHex  string   `json:"nonce_hex"`
	// PRC-A-22 / PRC-B-22: what a re-placement needs. Stages is the layer split that was signed; Trust the
	// request's required level ("public", "trusted", "private"; "" = a hand-written plan that is not re-placed);
	// Auto marks a plan the gateway chose itself from attached nodes (only those are re-placed); Supersedes is
	// the plan id this plan replaced after its lease expired. All omitted in older journal lines.
	Stages     []PlanStage `json:"stages,omitempty"`
	Trust      string      `json:"trust,omitempty"`
	Auto       bool        `json:"auto,omitempty"`
	Supersedes uint64      `json:"supersedes,omitempty"`
}

// PlanJournal is an append-only, reloadable record of the plans a gateway has
// issued. It is opened once (openPlanJournal) and appended to under a mutex;
// LoadPlanJournal replays it at start so live leases and issued plan ids are
// known across a restart. The C++ worker keeps the same idea as PlanLedger; this
// is the gateway half, so a restarted gateway does not hand out two leases for
// one live session or lose track of plans it issued before crashing.
type PlanJournal struct {
	mu    sync.Mutex
	path  string            // "" = journaling off
	lines []planJournalLine // in-memory index for dedupe/leases
	f     *os.File          // append handle, nil when off
}

// openPlanJournal opens (creating 0600 if needed) or appends to the journal at
// path and loads its existing records. A bad existing file fails closed (it is
// written by this gateway; a corrupt journal must be visible, not skipped).
//
// Security: CWE-59/CWE-22 (never follows a symlink to the journal), CWE-377
// (created 0600, no key material), CWE-400 (bounded by the plan TTL window).
func openPlanJournal(path string) (*PlanJournal, error) {
	if path == "" {
		return &PlanJournal{}, nil
	}
	// SECURITY: refuse a symlinked journal (CWE-59, CWE-22 path traversal).
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("plan journal path must not be a symlink")
	}
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return nil, errors.New("plan journal path must be a regular file")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("plan journal: %w", err)
	}
	j := &PlanJournal{path: path, f: f}
	if err := j.load(); err != nil {
		f.Close()
		return nil, err
	}
	return j, nil
}

// load reads every existing line into the in-memory index. Called once at start.
// A malformed line is refused (fail closed) rather than skipped.
func (j *PlanJournal) load() error {
	if j.path == "" {
		return nil
	}
	data, err := os.ReadFile(j.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // absent journal: first run
		}
		return fmt.Errorf("plan journal: read: %w", err)
	}
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var l planJournalLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			return fmt.Errorf("plan journal line %d: %w", i+1, err)
		}
		j.lines = append(j.lines, l)
	}
	return nil
}

// record appends one plan to the journal, fsyncing before returning (fail closed:
// if the record cannot be made durable the plan is not reported as issued).
func (j *PlanJournal) record(p *ExecutionPlan, meta planMeta) error {
	if j == nil || j.path == "" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	peers := make([]string, len(p.Stages))
	for i, s := range p.Stages {
		peers[i] = s.PeerID
	}
	line := planJournalLine{PlanID: p.PlanID, SessionID: p.SessionID, GatewayID: p.GatewayID,
		ModelName: p.Model.Name, ModelDig: p.Model.Digest, Peers: peers,
		IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt, NonceHex: hex.EncodeToString(p.Nonce[:]),
		Stages: append([]PlanStage(nil), p.Stages...), Trust: meta.Trust, Auto: meta.Auto, Supersedes: meta.Supersedes}
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := j.f.Write(b); err != nil {
		return fmt.Errorf("plan journal: append: %w", err)
	}
	if err := j.f.Sync(); err != nil {
		return fmt.Errorf("plan journal: fsync: %w", err)
	}
	j.lines = append(j.lines, line)
	return nil
}

// Live returns the journal entries whose lease has not expired as of now. After a
// restart this is what lets the gateway report what is still in flight.
func (j *PlanJournal) Live(now int64) []planJournalLine {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]planJournalLine, 0, len(j.lines))
	for _, l := range j.lines {
		if l.ExpiresAt > now {
			out = append(out, l)
		}
	}
	return out
}

// Close closes the journal file. Safe to call when journaling is off.
func (j *PlanJournal) Close() error {
	if j == nil || j.f == nil {
		return nil
	}
	return j.f.Close()
}

// planSigner signs plans with the gateway's dedicated plan key.
type planSigner struct {
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	gatewayID string
	now       func() time.Time // wall clock; tests replace it

	// journal (PLAN_JOURNAL_FILE, optional) is the append-only record of every
	// plan this gateway issues; see PlanJournal. Nil/empty = no journaling.
	journal *PlanJournal
}

// newPlanSigner loads (or creates, mode 0600) the plan key from cfg.PlanKeyFile.
// nodePub is the node-command public key when node attachment is on (nil otherwise).
//
// Security: NIST SP 800-57 key separation. The same seed in both files is refused, so a
// signature made for one purpose can never be presented as the other.
func newPlanSigner(cfg Config, nodePub ed25519.PublicKey) (*planSigner, error) {
	priv, err := loadOrCreateSeedKey(cfg.PlanKeyFile, "plan key file")
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if nodePub != nil && bytes.Equal(pub, nodePub) {
		return nil, errors.New("GATEWAY_PLAN_KEY_FILE must hold a different key from GATEWAY_NODE_KEY_FILE")
	}
	// Open the optional plan journal (PLAN_JOURNAL_FILE). A bad journal stops the
	// start (fail closed): the gateway must not start blind about plans it issued.
	// When PLAN_JOURNAL_FILE is empty the signer runs without one (as before).
	var j *PlanJournal
	if cfg.PlanJournalFile != "" {
		j, err = openPlanJournal(cfg.PlanJournalFile)
		if err != nil {
			return nil, fmt.Errorf("plan journal: %w", err)
		}
	}
	return &planSigner{priv: priv, pub: pub, gatewayID: cfg.GatewayID, now: time.Now, journal: j}, nil
}

// publicHex is the plan public key as 64 lowercase hex characters.
func (ps *planSigner) publicHex() string { return hex.EncodeToString(ps.pub) }

// errPlanInternal marks a failure that is the gateway's fault (random source, self-check),
// answered as 500 without details (CWE-209).
var errPlanInternal = errors.New("plan could not be signed")

// randUint64 returns a non-zero random uint64 from crypto/rand.
func randUint64() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if v := binary.BigEndian.Uint64(b[:]); v != 0 {
			return v, nil
		}
	}
}

// planRequest is the body of POST /v1/admin/plans. Stage indexes are assigned from the
// order of stages; the gateway chooses the plan id, session id, nonce and validity window.
type planRequest struct {
	Model  PlanModel `json:"model"`
	Stages []struct {
		PeerID      string `json:"peer_id"`
		DeviceIndex uint32 `json:"device_index"`
		LayerBegin  uint32 `json:"layer_begin"`
		LayerEnd    uint32 `json:"layer_end"`
	} `json:"stages"`
	TTLSeconds *int64 `json:"ttl_s"`
	// meta is set by the gateway only (never decoded from the body: json:"-"), see planMeta.
	meta planMeta `json:"-"`
}

// planMeta is what the gateway itself knows about a plan request and stores in the journal (plan_place.go).
type planMeta struct {
	Trust      string // required trust level name the stages were chosen at; "" = hand-written plan
	Auto       bool   // the gateway chose the stages (nxm_plans.go)
	Supersedes uint64 // plan id this one replaces (expired lease re-placed)
}

// parsePlanRequest decodes body strictly: unknown fields, wrong types, negative or
// fractional numbers and trailing data are refused (CWE-20).
func parsePlanRequest(body Map) (*planRequest, error) {
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > planRequestLimit {
		return nil, errors.New("request too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req planRequest
	if err := dec.Decode(&req); err != nil {
		return nil, errors.New("invalid plan request: expected {model:{name,digest,layer_count}, stages:[{peer_id,device_index,layer_begin,layer_end}], ttl_s}")
	}
	return &req, nil
}

// sign builds, validates, signs and self-verifies a plan from req.
//
// Security: the digest is lower-cased only after it is checked to be hex, so the signed value
// is canonical; the gateway verifies its own signature and re-validates before returning,
// so a fault cannot hand out a malformed or unverifiable plan (fail closed).
func (ps *planSigner) sign(req *planRequest) (*ExecutionPlan, error) {
	ttl := int64(planDefaultTTL)
	if req.TTLSeconds != nil {
		ttl = *req.TTLSeconds
	}
	if ttl < planMinTTL || ttl > planMaxTTL {
		return nil, fmt.Errorf("ttl_s must be %d-%d", planMinTTL, planMaxTTL)
	}
	if len(req.Stages) > planMaxStages {
		return nil, fmt.Errorf("stages must list %d-%d stages", planMinStages, planMaxStages)
	}
	model := req.Model
	model.Name = strings.TrimSpace(model.Name)
	if d := strings.TrimSpace(model.Digest); len(d) == 64 && isHex(d) {
		model.Digest = strings.ToLower(d)
	}
	now := ps.now().Unix()
	p := &ExecutionPlan{Model: model, GatewayID: ps.gatewayID, IssuedAt: now, ExpiresAt: now + ttl}
	for i, s := range req.Stages {
		p.Stages = append(p.Stages, PlanStage{Index: uint16(i), PeerID: s.PeerID, DeviceIndex: s.DeviceIndex,
			LayerBegin: s.LayerBegin, LayerEnd: s.LayerEnd})
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	var err error
	// SECURITY: unpredictable ids and nonce from the CSPRNG (CWE-330, CWE-294).
	if p.PlanID, err = randUint64(); err != nil {
		return nil, errPlanInternal
	}
	if p.SessionID, err = randUint64(); err != nil {
		return nil, errPlanInternal
	}
	if _, err := rand.Read(p.Nonce[:]); err != nil {
		return nil, errPlanInternal
	}
	msg := p.canonicalBytes()
	p.Signature = ed25519.Sign(ps.priv, msg)
	// SECURITY: self-check before release (fail closed).
	if !ed25519.Verify(ps.pub, msg, p.Signature) || p.validate() != nil {
		return nil, errPlanInternal
	}
	// Record the issued plan in the optional journal (fsynced) so a restarted
	// gateway still knows this lease is live. If journaling is on and the record
	// cannot be written, fail closed rather than hand out an unrecorded lease.
	if ps.journal != nil {
		if err := ps.journal.record(p, req.meta); err != nil {
			return nil, errPlanInternal
		}
	}
	return p, nil
}

// isHex reports whether s is only hex digits (either case).
func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// keyView is the answer of GET /v1/admin/plans/key: what a stage worker's trust file and
// --trusted-gateway need.
func (ps *planSigner) keyView() Map {
	return Map{"gateway_id": ps.gatewayID, "public_key_hex": ps.publicHex(),
		"trust_line": ps.gatewayID + " " + ps.publicHex(), "version": planTag,
		"max_ttl_s": planMaxTTL, "default_ttl_s": planDefaultTTL}
}

// adminSignPlan serves POST /v1/admin/plans for an authenticated admin (keyID for the log).
func (g *Gateway) adminSignPlan(body Map, keyID, reqID string) (Map, *apiErr) {
	return g.adminSignPlanMeta(body, keyID, reqID, planMeta{})
}

// adminSignPlanMeta is adminSignPlan with the gateway-side journal metadata (plan_place.go).
func (g *Gateway) adminSignPlanMeta(body Map, keyID, reqID string, meta planMeta) (Map, *apiErr) {
	req, err := parsePlanRequest(body)
	if err != nil {
		return nil, newErr(400, err.Error(), "invalid_request")
	}
	req.meta = meta
	p, err := g.plans.sign(req)
	if err != nil {
		if errors.Is(err, errPlanInternal) {
			return nil, newErr(500, errPlanInternal.Error(), "internal")
		}
		return nil, newErr(400, err.Error(), "invalid_request")
	}
	enc := p.encode()
	sum := sha256.Sum256(enc)
	peers := make([]string, len(p.Stages))
	for i, s := range p.Stages {
		peers[i] = s.PeerID
	}
	// SECURITY: audit record of every authorization issued (NIST AU-2, AU-12). Ids and names
	// were allow-listed above, so they cannot inject into the log (CWE-117); no key material.
	g.log.Info("plan signed", "request_id", reqID, "key_id", keyID, "plan_id", strconv.FormatUint(p.PlanID, 10),
		"session_id", strconv.FormatUint(p.SessionID, 10), "model", p.Model.Name, "model_digest", p.Model.Digest,
		"stages", len(p.Stages), "peers", strings.Join(peers, ","), "expires_at_s", p.ExpiresAt)
	return Map{
		"plan": p.view(), "plan_b64": base64.StdEncoding.EncodeToString(enc),
		"plan_sha256": hex.EncodeToString(sum[:]), "gateway_id": p.GatewayID,
		"gateway_public_key_hex": g.plans.publicHex(),
	}, nil
}

// validPlanConfig checks the plan-signing settings (called from Config.Validate).
func validPlanConfig(c *Config) error {
	// A plan journal without the plan key would record plans the gateway cannot
	// sign (and start off); that is a misconfiguration, so refuse it (fail closed).
	// Checked first, before the PlanKeyFile early-return below.
	if c.PlanJournalFile != "" && c.PlanKeyFile == "" {
		return errors.New("GATEWAY_PLAN_JOURNAL_FILE needs GATEWAY_PLAN_KEY_FILE")
	}
	if c.PlanKeyFile == "" {
		return nil
	}
	if !planIDRe.MatchString(c.GatewayID) {
		return errors.New("GATEWAY_ID must match [A-Za-z0-9._:-]{1,128} when GATEWAY_PLAN_KEY_FILE is set")
	}
	// SECURITY: key separation by path (NIST SP 800-57); New() also compares the keys.
	if c.NodeKeyFile != "" && filepath.Clean(c.NodeKeyFile) == filepath.Clean(c.PlanKeyFile) {
		return errors.New("GATEWAY_PLAN_KEY_FILE must differ from GATEWAY_NODE_KEY_FILE")
	}
	return nil
}
