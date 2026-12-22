package gateway

// federation_member.go -- the federation member client (platform roadmap phase 7, slice 7a).
//
// Purpose: lets this gateway join a federation hub (docs/features/federation-design.md) so that
// requests the hub receives can run on this network's nodes. The gateway is the *member*: it
// opens an outbound HTTPS link to the hub, the way a node connects to its gateway, and needs no
// new open port:
//
//	member --hello (enrollment token), auth (Ed25519 challenge)--> hub
//	member --heartbeat: capacity record--> hub --signed commands (fed_infer, fed_cancel)--> member
//	member: verify the envelope, run the request as the internal key "federation"
//	member --command_result: the answer, rebuilt from allow-listed fields--> hub
//
// Settings: GATEWAY_FEDERATION and GATEWAY_FEDERATION_* (config.go, validFederationConfig).
// Admin routes (server.go): GET /v1/admin/federation (link state, last capacity record, quota
// used) and POST /v1/admin/federation/leave (drop the link at once, remembered across restarts).
//
// Inputs / trust boundaries:
//   - Everything the hub sends is untrusted until verified. Commands are Ed25519 envelopes in the
//     NODE-SPEC 3.1 layout with the tag "P2PFED-CMD-V1", verified with the pinned hub keys
//     (GATEWAY_FEDERATION_HUB_KEYS). Even a verified command is only a request: it runs under the
//     member's own limits, scheduler, trust levels and model catalog.
//   - The hub's answers to hello, auth and heartbeat (hub id, nonces, session token) are size-
//     and pattern-checked before use.
//   - The member's secrets: the enrollment token (GATEWAY_FEDERATION_TOKEN_FILE) and the member
//     key (GATEWAY_FEDERATION_KEY_FILE). Neither is logged or returned by any route.
//
// Security controls:
//   - NIST AC-6, AC-3, CWE-269: the hub can send exactly two command types, fed_infer and
//     fed_cancel. Every other type is refused. There is no command that reads or changes keys,
//     users, files, nodes or settings, so even a stolen hub key can only spend the federation
//     key's quota.
//   - NIST SC-8, SC-13, IA-3, CWE-345, CWE-294: strict envelope parsing (missing, null and
//     unknown fields refused), lifetime at most 300 s, 30 s clock skew, signature over the tagged
//     layout, and a replay cache keyed on the decoded nonce that keeps every nonce until its
//     envelope expires (a full cache refuses commands instead of forgetting nonces).
//   - NIST SC-8, SC-23, CWE-319, CWE-295: https:// only (no plaintext option, not even with
//     GATEWAY_ALLOW_INSECURE_HTTP), TLS 1.2 minimum, certificate verification always on, optional
//     private CA, leaf pin and mutual TLS. Redirects are never followed, so the bearer token
//     cannot be sent to another host (CWE-601).
//   - NIST AC-4, CWE-200: effective trust. A request runs only on nodes at the higher of the
//     request's level and GATEWAY_FEDERATION_MIN_NODE_TRUST; "private" requests are refused, as
//     private is the hub operator's own machines only. The capacity record carries model names,
//     digests and node counts per level, never node ids, names, addresses or hardware.
//   - NIST SC-5, CWE-770, CWE-400: GATEWAY_FEDERATION_MAX_CONCURRENT requests at a time (half of
//     them at most for one hub user), the monthly token cap and rate limit of the federation key,
//     the gateway's own concurrency limits, at most 32 commands per heartbeat, bounded answers
//     from the hub and bounded results to it.
//   - NIST AU-2, AU-3, AU-12, CWE-532, CWE-117: one structured log record per federated request
//     and per link event (request id, model, level, token counts, outcome, duration), never the
//     prompt or the answer. Values from the hub are pattern-checked before they reach a log.
//   - NIST SP 800-57 key separation, CWE-321: the member key must differ from the node command key
//     and the plan key; its signatures carry their own tag ("P2PFED-AUTH-V1").
//   - NIST AC-2(3): leaving is local and immediate, and nothing on the member depends on the hub.
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/tls, net/http).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

const (
	// fedProtocolVersion is the member protocol version sent in hello.
	fedProtocolVersion = 1
	// fedKeyID is the id of the internal key federated requests run as. Real key ids are "k" plus
	// 10 hex characters or "admin-root", so it cannot collide with one.
	fedKeyID = "federation"
	// originPublicNetwork is the signed command origin of work that came from the public network;
	// a node with serve_public_network false refuses it (NODE-SPEC section 3.5).
	originPublicNetwork = "public_network"
	// fedHeartbeatEvery is the time between heartbeats; fedMaxBackoff caps the wait after errors.
	fedHeartbeatEvery = 5 * time.Second
	fedMaxBackoff     = 60 * time.Second
	// fedCallTimeout bounds one HTTP call to the hub.
	fedCallTimeout = 30 * time.Second
	// fedCommandsPerHeartbeat is the most commands one heartbeat answer may carry; more are
	// refused without running (CWE-770).
	fedCommandsPerHeartbeat = 32
	// fedMaxSmallAnswer bounds the hub's hello, auth and result answers; fedMaxHeartbeatAnswer
	// bounds a heartbeat answer (up to 32 signed commands).
	fedMaxSmallAnswer     = 64 << 10
	fedMaxHeartbeatAnswer = 16 << 20
	// fedMaxTTL and fedMaxSkew are the envelope lifetime and clock skew limits (NODE-SPEC 3.1).
	fedMaxTTL  = 300
	fedMaxSkew = 30
	// fedReplayCap bounds the replay cache. Nonces stay until their envelope expires; when the
	// cache is full of live nonces, commands are refused (fail closed) rather than forgotten.
	fedReplayCap = 16384
	// fedMaxModels bounds the capacity record; fedMaxMessages and fedMaxAnswerBytes bound one
	// request and its answer.
	fedMaxModels      = 256
	fedMaxMessages    = 256
	fedMaxAnswerBytes = 4 << 20
	// fedMaxTokenFile bounds the enrollment token file; fedMaxCAFile bounds the CA bundle.
	fedMaxTokenFile = 4096
	fedMaxCAFile    = 1 << 20
	// fedReportSlots bounds results being sent to the hub at once.
	fedReportSlots = 64
)

var (
	// fedAuthTag and fedCmdTag separate federation signatures from node signatures (node_attach.go
	// uses P2PNODE-*): neither can be replayed as the other.
	fedAuthTag = []byte("P2PFED-AUTH-V1")
	fedCmdTag  = []byte("P2PFED-CMD-V1")
	// fedIDRe is the pattern of the hub id, command ids, request ids and user pseudonyms (CWE-117). It now lives in
	// internal/federation (ADR-051 R-3); this name forwards to it.
	fedIDRe = federation.IDRe
	// fedTokenRe is a bearer token as it may appear in an Authorization header (CWE-113).
	fedTokenRe = regexp.MustCompile(`^[\x21-\x7e]{16,512}$`)
)

// fedAuthBytes is the transcript the member signs in auth: tag || client nonce || server nonce ||
// hub id, the node attachment layout (authBytes) with the federation tag.
func fedAuthBytes(cn, sn []byte, hubID string) []byte {
	out := append(append([]byte{}, fedAuthTag...), cn...)
	out = append(out, sn...)
	return append(out, hubID...)
}

// validFederationConfig checks the GATEWAY_FEDERATION_* settings. It does no I/O (the admin
// config wizard runs it on proposed settings); the files are read by newFedMember.
//
// SECURITY: fail closed on anything that would not do what the operator expects (CWE-636): an
// http:// hub, a malformed key, missing secrets, shared key files or limits out of range stop
// start-up.
func validFederationConfig(c *Config) error {
	switch c.Federation {
	case "off":
		return nil // a switch: "off" plus a restart is one documented way to leave
	case "on":
	default:
		return errors.New("GATEWAY_FEDERATION must be off or on")
	}
	if c.PublicOffer {
		// The hub and its key come from verified discovery adverts, so no fixed hub setting may be present.
		if err := validPublicOffer(c); err != nil {
			return err
		}
	} else if err := validFixedHub(c); err != nil {
		return err
	}
	switch {
	case c.FederationOpen && c.FederationTokenFile != "":
		// One door at a time: an open join has no token, so a token file is a mistake (CWE-636).
		return errors.New("GATEWAY_FEDERATION_OPEN joins without a token; unset GATEWAY_FEDERATION_TOKEN_FILE")
	case !c.FederationOpen && c.FederationTokenFile == "":
		return errors.New("GATEWAY_FEDERATION needs GATEWAY_FEDERATION_TOKEN_FILE (the hub's member enrollment token)")
	}
	if c.FederationKeyFile == "" {
		return errors.New("GATEWAY_FEDERATION needs GATEWAY_FEDERATION_KEY_FILE (the member's own key, created on first start)")
	}
	// SECURITY: key separation (NIST SP 800-57): one file per key and purpose.
	kf := filepath.Clean(c.FederationKeyFile)
	for _, other := range []string{c.NodeKeyFile, c.PlanKeyFile, c.FederationTokenFile} {
		if other != "" && filepath.Clean(other) == kf {
			return errors.New("GATEWAY_FEDERATION_KEY_FILE must differ from GATEWAY_NODE_KEY_FILE, GATEWAY_PLAN_KEY_FILE and GATEWAY_FEDERATION_TOKEN_FILE")
		}
	}
	if c.FederationTLSPin != "" {
		if b, err := hex.DecodeString(c.FederationTLSPin); err != nil || len(b) != sha256.Size {
			return errors.New("GATEWAY_FEDERATION_TLS_PIN_SHA256 must be the SHA-256 of the hub's certificate (64 hex characters)")
		}
	}
	if c.FederationProxy != "" {
		if _, err := parseFedProxy(c.FederationProxy); err != nil {
			return err
		}
	}
	if (c.FederationClientCert == "") != (c.FederationClientKey == "") {
		return errors.New("GATEWAY_FEDERATION_CLIENT_CERT and GATEWAY_FEDERATION_CLIENT_KEY must be set together")
	}
	if c.FederationMaxConcurrent < 1 || c.FederationMaxConcurrent > 256 {
		return errors.New("GATEWAY_FEDERATION_MAX_CONCURRENT must be 1-256")
	}
	if c.FederationMaxConcurrent > c.MaxConcurrentPerKey {
		return errors.New("GATEWAY_FEDERATION_MAX_CONCURRENT must not exceed GATEWAY_MAX_CONCURRENT_PER_KEY (the federation key is a key like any other)")
	}
	if c.FederationMonthlyTokens < 1 || c.FederationMonthlyTokens > 1e15 {
		return errors.New("GATEWAY_FEDERATION_MONTHLY_TOKENS must be 1-1000000000000000")
	}
	if !validTrustName(c.FederationMinNodeTrust) {
		return errors.New("GATEWAY_FEDERATION_MIN_NODE_TRUST must be private, trusted or public")
	}
	if len(c.FederationModels) > maxKeyModels {
		return fmt.Errorf("GATEWAY_FEDERATION_MODELS lists more than %d models", maxKeyModels)
	}
	if err := validModelScope(c.FederationModels); err != nil {
		return fmt.Errorf("GATEWAY_FEDERATION_MODELS: %w", err)
	}
	return nil
}

// validHubURL accepts only an https:// URL with a host and no credentials, query or fragment.
//
// SECURITY: no plaintext option (CWE-319); userinfo would put a password in configuration that
// logs and the admin wizard show (CWE-522); a path is allowed so a hub can sit behind a prefix.
func validHubURL(raw string) error {
	bad := errors.New("GATEWAY_FEDERATION_URL must be an https:// URL with a host (no user info, query or fragment)")
	if raw == "" || len(raw) > 2048 {
		return bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(raw, " \t\r\n") {
		return bad
	}
	return nil
}

// parseFedProxy checks GATEWAY_FEDERATION_PROXY: http://host:port with nothing else (ADR-026 phase 3).
//
// The proxy is a CONNECT tunnel (the reach sidecar, p2pegress in gateway mode), so the hop to it is plain HTTP on the
// private network while the hub's own TLS runs inside the tunnel and is verified as usual.
//
// SECURITY: no user info (a password in a setting the admin wizard shows, CWE-522), no path, query or fragment, and
// an explicit port, so the value can only mean one proxy (CWE-20). https:// proxies are not offered: the tunnel
// already carries verified TLS to the hub, and a second TLS layer would need its own trust settings.
func parseFedProxy(raw string) (*url.URL, error) {
	bad := errors.New("GATEWAY_FEDERATION_PROXY must be http://host:port (a CONNECT proxy such as the reach sidecar; no user info, path or query)")
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return nil, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Hostname() == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, bad
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return nil, bad
	}
	return &url.URL{Scheme: "http", Host: u.Host}, nil
}

// fedEnvelope is a signed hub command in the NODE-SPEC 3.1 layout. GatewayID holds the hub id.
type fedEnvelope struct {
	PayloadB64, SignatureHex, GatewayID, NonceHex, CommandID string
	IssuedAtUnix, ExpiresAtUnix                              int64
}

// parseFedEnvelope decodes one envelope strictly.
//
// SECURITY: every required field must be present, not null and of the right type, and unknown
// fields are refused (CWE-20, CWE-1287). Keys match exactly (encoding/json would also accept
// "Payload_B64" for a struct field).
func parseFedEnvelope(raw []byte) (*fedEnvelope, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	e := &fedEnvelope{}
	spec := []struct {
		key      string
		dst      any
		required bool
	}{
		{"payload_b64", &e.PayloadB64, true},
		{"signature_hex", &e.SignatureHex, true},
		{"gateway_id", &e.GatewayID, true},
		{"issued_at_unix", &e.IssuedAtUnix, true},
		{"expires_at_unix", &e.ExpiresAtUnix, true},
		{"nonce_hex", &e.NonceHex, true},
		{"command_id", &e.CommandID, false},
	}
	known := 0
	for _, f := range spec {
		v, ok := fields[f.key]
		if !ok || string(v) == "null" {
			if f.required {
				return nil, false
			}
			continue
		}
		known++
		if json.Unmarshal(v, f.dst) != nil {
			return nil, false
		}
	}
	if known != len(fields) {
		return nil, false // an unknown field, or a null command_id (absent is the way to omit it)
	}
	return e, true
}

// fedVerifier checks hub command envelopes against the pinned hub keys.
type fedVerifier struct {
	keys     []ed25519.PublicKey
	maxBytes int
	mu       sync.Mutex
	// seen maps a decoded nonce (hex) to its envelope's expiry; entries live until then.
	seen map[string]int64
}

func newFedVerifier(hexKeys []string, maxBytes int) (*fedVerifier, error) {
	v := &fedVerifier{maxBytes: maxBytes, seen: map[string]int64{}}
	for _, k := range hexKeys {
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad hub key")
		}
		v.keys = append(v.keys, ed25519.PublicKey(b))
	}
	return v, nil
}

// verify returns the command payload of raw, or a fixed error code. The checks run in the
// NODE-SPEC order (invalid_argument, untrusted_hub, ttl_too_long, from_future, expired,
// bad_signature, replay), plus too_large before the signature and replay_cache_full.
func (v *fedVerifier) verify(raw []byte, hubID string, now int64) (Map, string) {
	e, ok := parseFedEnvelope(raw)
	if !ok {
		return nil, "invalid_argument"
	}
	nonce, err1 := hex.DecodeString(e.NonceHex)
	sig, err2 := hex.DecodeString(e.SignatureHex)
	payload, err3 := base64.StdEncoding.Strict().DecodeString(e.PayloadB64)
	// SECURITY: Go's decoder skips CR and LF even in strict mode; the nodes refuse them (CWE-20).
	if err1 != nil || err2 != nil || err3 != nil || strings.ContainsAny(e.PayloadB64, "\r\n") ||
		len(nonce) < 16 || len(nonce) > 64 || len(sig) != ed25519.SignatureSize {
		return nil, "invalid_argument"
	}
	if hubID == "" || e.GatewayID != hubID {
		return nil, "untrusted_hub"
	}
	// SECURITY: the envelope is not authenticated yet, so the difference must not wrap (CWE-190).
	if e.ExpiresAtUnix <= e.IssuedAtUnix || uint64(e.ExpiresAtUnix)-uint64(e.IssuedAtUnix) > fedMaxTTL {
		return nil, "ttl_too_long"
	}
	if e.IssuedAtUnix > now+fedMaxSkew {
		return nil, "from_future"
	}
	if now >= e.ExpiresAtUnix {
		return nil, "expired"
	}
	if len(payload) > v.maxBytes {
		return nil, "too_large" // CWE-770: before any further work on it
	}
	msg := taggedEnvelopeBytes(fedCmdTag, e.GatewayID, e.IssuedAtUnix, e.ExpiresAtUnix, nonce, payload)
	good := false
	for _, k := range v.keys { // one or two pinned keys (a rotation)
		good = good || ed25519.Verify(k, msg, sig)
	}
	if !good {
		return nil, "bad_signature"
	}
	// SECURITY: the replay key is the decoded nonce, so a re-cased hex copy is the same nonce
	// (CWE-294). Entries are kept until the envelope expires, so a burst of commands cannot push
	// a live nonce out of the cache.
	key := hex.EncodeToString(nonce)
	v.mu.Lock()
	if _, dup := v.seen[key]; dup {
		v.mu.Unlock()
		return nil, "replay"
	}
	if len(v.seen) >= fedReplayCap {
		for n, exp := range v.seen {
			if exp <= now {
				delete(v.seen, n)
			}
		}
	}
	if len(v.seen) >= fedReplayCap {
		v.mu.Unlock()
		return nil, "replay_cache_full" // fail closed (CWE-770, CWE-294)
	}
	v.seen[key] = e.ExpiresAtUnix
	v.mu.Unlock()
	var cmd Map
	if json.Unmarshal(payload, &cmd) != nil || cmd == nil {
		return nil, "invalid_argument"
	}
	// The optional outer command_id only labels the envelope; when present it must match.
	if e.CommandID != "" && cmd["command_id"] != e.CommandID {
		return nil, "invalid_argument"
	}
	return cmd, ""
}

// fedJob is one federated request in flight.
type fedJob struct {
	cancel    context.CancelFunc
	user      string
	cancelled bool
}

// fedCounts are the member's counters, shown by GET /v1/admin/federation.
type fedCounts struct {
	Accepted  int64 `json:"accepted"`
	Completed int64 `json:"completed"`
	Failed    int64 `json:"failed"`
	Cancelled int64 `json:"cancelled"`
	Refused   int64 `json:"refused"`  // verified commands the member would not run
	Rejected  int64 `json:"rejected"` // envelopes that failed verification
	Dropped   int64 `json:"results_not_sent"`
	// Experience sharing (experience_share.go): own records the hub accepted, foreign records stored, foreign
	// records not stored (invalid, or below GATEWAY_EXPERIENCE_ACCEPT_TRUST).
	ExperienceShared   int64 `json:"experience_shared"`
	ExperienceReceived int64 `json:"experience_received"`
	ExperienceRefused  int64 `json:"experience_refused"`
}

// fedMember is the federation client of one gateway (nil on Gateway when federation is off).
type fedMember struct {
	g        *Gateway
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	memberID string
	token    string // the enrollment token; SECURITY: never logged or returned (CWE-532)
	// op signs open hellos with the operator's identity (GATEWAY_FEDERATION_OPERATOR, federation_hub_operator.go).
	op       *operatorSigner
	base     string // hub URL without the trailing slash
	client   *http.Client
	verifier *fedVerifier
	key      *APIKey // the internal federation key; it has no secret and never authenticates
	minNode  Trust   // GATEWAY_FEDERATION_MIN_NODE_TRUST
	// hubMu guards base, verifier and hubGWID, which a discovery-driven member (GATEWAY_PUBLIC_OFFER) rebinds
	// from the loop goroutine while the admin API reads them.
	hubMu    sync.RWMutex
	offer    *offerSource // nil when the hub is fixed by configuration
	hubGWID  string       // discovery id of the bound hub (offer mode)
	leftFile string       // <GATEWAY_FEDERATION_KEY_FILE>.left: present = the operator left
	now      func() time.Time
	ctx      context.Context
	stop     context.CancelFunc
	reports  chan struct{} // fedReportSlots tokens
	once     sync.Once
	wg       sync.WaitGroup

	mu            sync.Mutex
	state         string // starting, connected, disconnected, left
	hubID         string
	hubA2ADir     bool   // the hub keeps an A2A card directory (a2a_dir_v1, a2a_directory.go)
	a2aWarned     bool   // a refusal was logged once this join (no log flood on every heartbeat)
	a2aPublished  bool   // the hub accepted this join's card (retried on heartbeats until then)
	session       string // SECURITY: never logged or returned (CWE-532)
	lastErr       string // a fixed code, never hub text
	lastHeartbeat time.Time
	lastCapacity  Map
	hubNested     bool // the hub said it takes gateways, depth and kind in the record (slice 7g)
	hubTrace      bool // the hub sends its trace context with fed_infer (fedTraceFeature, tracing.go)
	hubPayAttest  bool // the hub co-signs paid jobs with members (payFedAttestFeature, pay_federation.go, NSR-33f)
	hubShards     bool // the hub takes shard adverts (fedShardsFeature, federation_shards.go, NR-6)
	hubAccounts   bool // the hub announces an account service (phase A2b, federation_hub_accounts.go)
	leftAt        time.Time
	running       map[string]*fedJob
	perUser       map[string]int
	counts        fedCounts
	// Experience sharing (experience_share.go): the earliest time of the next batch, and the session in which the
	// hub said it does not relay records (not asked again until the member joins anew).
	expNext       time.Time
	expOffSession string
	// NR-11 inventory digests (federation_inventory.go).
	inv memberInventory
	// hubBoards: the hub announced boards_v1 at hello (NR-11 shared boards, federation_boards.go).
	hubBoards bool
	// hubCoord: the hub announced coord_v1 (CWF-17 hub queues, coord_federation.go).
	hubCoord bool
}

// newFedMember loads the federation secrets and builds the hub client. The link starts with
// start (from Serve).
//
// SECURITY: the token file and the key file get the same owner-only checks as the node key
// (CWE-732); the member key must differ from the node command key and the plan key (NIST SP
// 800-57); errors never contain file content.
func newFedMember(g *Gateway) (*fedMember, error) {
	c := g.Cfg
	tok := "" // open join: no token, no Authorization header
	if !c.FederationOpen {
		var err error
		if tok, err = readSecretFile(c.FederationTokenFile, "federation token file"); err != nil {
			return nil, err
		}
		if !fedTokenRe.MatchString(tok) {
			return nil, errors.New("federation token file must hold one token of 16-512 printable characters")
		}
	}
	priv, err := loadOrCreateSeedKey(c.FederationKeyFile, "federation key file")
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if g.attach != nil && bytes.Equal(pub, g.attach.ident.Pub) {
		return nil, errors.New("the federation key must differ from the node command key")
	}
	if g.plans != nil && strings.EqualFold(hex.EncodeToString(pub), g.plans.publicHex()) {
		return nil, errors.New("the federation key must differ from the plan key")
	}
	var v *fedVerifier
	if !c.PublicOffer { // offer mode binds hub and key later, from a verified advert
		if v, err = newFedVerifier(c.FederationHubKeys, int(c.MaxBodyBytes)); err != nil {
			return nil, err
		}
	}
	hc, err := fedHTTPClient(c)
	if err != nil {
		return nil, err
	}
	minNode, _ := ParseTrust(c.FederationMinNodeTrust)
	capTokens := c.FederationMonthlyTokens
	key := &APIKey{ID: fedKeyID, Name: fedKeyID, Role: "user", MonthlyCap: &capTokens, MinTrust: minNode.String()}
	if len(c.FederationModels) > 0 {
		key.Models = append([]string{}, c.FederationModels...)
	}
	ctx, stop := context.WithCancel(context.Background())
	m := &fedMember{g: g, priv: priv, pub: pub, memberID: sha256Hex(pub)[:40], token: tok,
		base: strings.TrimRight(c.FederationURL, "/"), client: hc, verifier: v, key: key, minNode: minNode,
		leftFile: c.FederationKeyFile + ".left", now: time.Now, ctx: ctx, stop: stop,
		reports: make(chan struct{}, fedReportSlots), state: "starting",
		running: map[string]*fedJob{}, perUser: map[string]int{}}
	if c.PublicOffer {
		m.offer = newOfferSource(g)
	}
	if c.FederationOperator == "on" {
		m.op = g.sharedOperatorSigner()
	}
	if st, err := os.Lstat(m.leftFile); err == nil {
		m.state, m.leftAt = "left", st.ModTime()
		log.Printf("federation: this gateway left the federation (%s exists); remove that file and restart to join again", m.leftFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cannot check the federation leave marker")
	}
	return m, nil
}

// readSecretFile reads a short secret from path: a regular file of at most 4 KiB that group and
// others cannot read (POSIX). The value is trimmed. Errors never contain the content.
func readSecretFile(path, label string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read " + label)
	}
	defer f.Close()
	st, err := f.Stat() // SECURITY: Stat on the open handle: the file checked is the file read (CWE-367)
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New(label + " must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New(label + " must not be readable by group or others (chmod 600)") // CWE-732
	}
	b, err := io.ReadAll(io.LimitReader(f, fedMaxTokenFile+1))
	if err != nil || len(b) > fedMaxTokenFile {
		return "", errors.New(label + " must be at most 4096 bytes")
	}
	return strings.TrimSpace(string(b)), nil
}

// fedHTTPClient builds the TLS client for the hub link.
//
// SECURITY: certificate verification stays on (CWE-295); TLS 1.2 minimum (NIST SP 800-52r2);
// the optional pin compares the SHA-256 of the leaf certificate, as nodes do (NODE-SPEC 10);
// redirects are never followed (CWE-601), so the bearer token only ever goes to the hub URL.
func fedHTTPClient(c Config) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.FederationCAFile != "" {
		f, err := os.Open(c.FederationCAFile)
		if err != nil {
			return nil, errors.New("cannot read GATEWAY_FEDERATION_CA_FILE")
		}
		pem, err := io.ReadAll(io.LimitReader(f, fedMaxCAFile+1))
		_ = f.Close()
		pool := x509.NewCertPool()
		if err != nil || len(pem) > fedMaxCAFile || !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("GATEWAY_FEDERATION_CA_FILE must hold PEM certificates (at most 1 MiB)")
		}
		cfg.RootCAs = pool
	}
	if c.FederationClientCert != "" {
		cert, err := tls.LoadX509KeyPair(c.FederationClientCert, c.FederationClientKey)
		if err != nil {
			return nil, errors.New("cannot load GATEWAY_FEDERATION_CLIENT_CERT / GATEWAY_FEDERATION_CLIENT_KEY")
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if pin := c.FederationTLSPin; pin != "" {
		want, _ := hex.DecodeString(pin) // validated in validFederationConfig
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			if s := sha256.Sum256(raw[0]); !bytes.Equal(s[:], want) {
				return errors.New("certificate pin mismatch")
			}
			return nil
		}
	}
	proxy := http.ProxyFromEnvironment
	if c.FederationProxy != "" {
		// ADR-026 phase 3: every hub request goes through this CONNECT proxy (the reach sidecar for a hub behind
		// NAT). SECURITY: the TLS config above (CA, pin, client certificate) still applies inside the tunnel, and the
		// server name stays the hub URL's host, so the proxy and the relay see only ciphertext (NIST SC-8, CWE-295).
		pu, err := parseFedProxy(c.FederationProxy)
		if err != nil {
			return nil, err
		}
		proxy = http.ProxyURL(pu)
	}
	tr := &http.Transport{TLSClientConfig: cfg, Proxy: proxy, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: fedCallTimeout, IdleConnTimeout: 90 * time.Second,
		MaxIdleConnsPerHost: 4}
	if c.PublicOffer && c.FederationProxy == "" {
		// SECURITY: offer mode takes the hub's address from an advert somebody else published, so the link goes to public
		// addresses only, checked on every connection like the probe before it (public_offer.go, CWE-918, CWE-367). No
		// environment proxy: the check must see the hub itself.
		tr.Proxy, tr.DialContext = nil, publicDialer(10*time.Second, false).DialContext
	}
	return &http.Client{Transport: tr, Timeout: fedCallTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// errFed is a link error with a fixed code (shown in the admin status, never hub text).
type errFed string

func (e errFed) Error() string { return string(e) }

const errFedSession = errFed("session_expired")

// call POSTs body to the hub path and returns the status and at most limit bytes of the answer.
// A transport error is returned as a fixed code; hub text is never logged (CWE-117, CWE-209).
func (m *fedMember) call(ctx context.Context, path, bearer string, body any, limit int64, operator ...string) (int, []byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, errFed("internal")
	}
	ctx, cancel := context.WithTimeout(ctx, fedCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", m.hubBase()+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, errFed("bad_hub_url")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "p2p-gateway-go-member/1")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if len(operator) == 1 && operator[0] != "" {
		// SECURITY: the operator token goes to the hub's hello only; it is never logged (CWE-532).
		req.Header.Set("X-P2P-Operator", operator[0])
	}
	res, err := m.client.Do(req)
	if err != nil {
		return 0, nil, errFed("hub_unreachable")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return res.StatusCode, nil, errFed("hub_unreachable")
	}
	if int64(len(data)) > limit {
		return res.StatusCode, nil, errFed("hub_answer_too_large") // CWE-770
	}
	return res.StatusCode, data, nil
}

// connect runs hello and auth and stores the new session.
func (m *fedMember) connect(ctx context.Context) error {
	cn := make([]byte, 32)
	if _, err := rand.Read(cn); err != nil {
		return errFed("internal")
	}
	opTok := ""
	if m.op != nil {
		// A fresh operator token per hello: the hub spends each token id once (federation_hub_operator.go).
		t, oerr := m.op.tokenFor(ctx, m.g.Cfg.FederationOperatorAudience)
		if oerr != nil {
			// SECURITY: fail closed: no open hello without the identity once this is on (CWE-636).
			return errFed("operator_sign_in")
		}
		opTok = t
	}
	st, data, err := m.call(ctx, "/v1/member/hello", m.token, Map{"protocol_version": fedProtocolVersion,
		"identity":         Map{"member_id": m.memberID, "public_key_hex": hex.EncodeToString(m.pub), "key_algorithm": "ed25519"},
		"client_nonce_hex": hex.EncodeToString(cn), "software": "p2p-gateway-go"}, fedMaxSmallAnswer, opTok)
	if err != nil {
		return err
	}
	if st == 403 && strings.Contains(string(data), `"operator_limit"`) {
		return errFed("operator_limit")
	}
	if st == 401 && strings.Contains(string(data), `"operator_required"`) {
		return errFed("operator_required")
	}
	if st == 401 || st == 403 {
		return errFed("enrollment_refused")
	}
	var hello struct {
		HubID       string   `json:"hub_id"`
		ServerNonce string   `json:"server_nonce_hex"`
		Features    []string `json:"features"`
	}
	sn, nerr := []byte(nil), error(nil)
	if st == 200 && json.Unmarshal(data, &hello) == nil {
		sn, nerr = hex.DecodeString(hello.ServerNonce)
	}
	if st != 200 || nerr != nil || len(sn) != 32 || !fedIDRe.MatchString(hello.HubID) {
		return errFed("bad_hub_answer")
	}
	m.mu.Lock()
	known := m.hubID
	m.mu.Unlock()
	if m.g.hub != nil && hello.HubID == m.g.hub.hubID {
		// SECURITY: a gateway never joins itself as a member (CWE-835).
		return errFed(fedLoopCode)
	}
	if known != "" && known != hello.HubID {
		// SECURITY: the hub id is part of every signed command; a different id on a reconnect is
		// another service or a misconfiguration, so the link stops (fail closed) until a restart.
		return errFed("hub_id_changed")
	}
	sig := ed25519.Sign(m.priv, fedAuthBytes(cn, sn, hello.HubID))
	st, data, err = m.call(ctx, "/v1/member/auth", "", Map{"member_id": m.memberID, "signature_hex": hex.EncodeToString(sig)}, fedMaxSmallAnswer)
	if err != nil {
		return err
	}
	var auth struct {
		Token string `json:"session_token"`
	}
	if st == 401 || st == 403 {
		return errFed("auth_refused")
	}
	if st != 200 || json.Unmarshal(data, &auth) != nil || !fedTokenRe.MatchString(auth.Token) {
		return errFed("bad_hub_answer")
	}
	m.mu.Lock()
	if m.state == "left" {
		m.mu.Unlock()
		return errFed("left")
	}
	m.hubID, m.session, m.state, m.lastErr = hello.HubID, auth.Token, "connected", ""
	m.hubNested = slices.Contains(hello.Features, fedNestedFeature)
	m.hubTrace = slices.Contains(hello.Features, fedTraceFeature)
	m.hubPayAttest = slices.Contains(hello.Features, payFedAttestFeature)
	m.hubShards = slices.Contains(hello.Features, fedShardsFeature)
	m.noteInventoryHello(hello.Features) // NR-11 (federation_inventory.go)
	// NR-11 shared boards (federation_boards.go)
	m.hubBoards = slices.Contains(hello.Features, fedBoardsFeature)
	m.noteCoordHello(hello.Features)    // CWF-17 hub queues (coord_federation.go)
	m.noteA2ADirHello(hello.Features)   // A2A-4a card directory (a2a_directory.go)
	m.noteHubFedHello(hello.Features)   // CSH-15 hub listings (hub_federation.go)
	m.noteBenchFedHello(hello.Features) // NBS-27 benchmark records (bench_federation.go)
	m.hubAccounts = slices.Contains(hello.Features, fedAccountsFeature)
	m.mu.Unlock()
	m.audit("joined", "", "", Map{"hub_id": hello.HubID, "member_id": m.memberID})
	m.publishA2ACard(ctx) // A2A-4a: list this gateway's A2A card on the hub (opt-in, never fails the join)
	return nil
}

// heartbeat sends the capacity record and handles the commands in the answer.
func (m *fedMember) heartbeat(ctx context.Context) error {
	m.mu.Lock()
	tok, hubID := m.session, m.hubID
	m.mu.Unlock()
	if tok == "" {
		return errFedSession
	}
	m.publishA2ACard(ctx) // A2A-4a: retried until the hub accepts it (e.g. after an admin approves the member)
	rec := m.capacity()
	wire, invRoot := m.inventoryWire(rec) // NR-11: only a digest when the inventory is unchanged
	st, data, err := m.call(ctx, "/v1/member/heartbeat", tok, Map{"capacity": wire}, fedMaxHeartbeatAnswer)
	if err == nil && m.inventoryResync(st, data) {
		wire, invRoot = m.inventoryWire(rec) // the hub lost the inventory: send it in full, once
		st, data, err = m.call(ctx, "/v1/member/heartbeat", tok, Map{"capacity": wire}, fedMaxHeartbeatAnswer)
	}
	if err != nil {
		return err
	}
	if st == 401 {
		m.mu.Lock()
		if m.session == tok {
			m.session = ""
		}
		m.mu.Unlock()
		return errFedSession
	}
	var hb struct {
		Commands []json.RawMessage `json:"commands"`
	}
	if st != 200 || json.Unmarshal(data, &hb) != nil {
		return errFed("bad_hub_answer")
	}
	m.mu.Lock()
	m.lastHeartbeat, m.lastCapacity = m.now(), rec
	m.mu.Unlock()
	m.inventoryAnswer(data, invRoot)
	m.shareExperience(ctx, tok)    // opt-in; at most one small call every ten minutes (experience_share.go)
	m.shareEmbodiedHeads(ctx, tok) // ENW-1 pack heads, opt-in, at most every 10 min (embodied_federation.go)
	m.shareHubListings(ctx, tok)   // CSH-15 hub listings, opt-in, trusted members, every 10 min (hub_federation.go)
	m.shareBenchRecords(ctx, tok)  // NBS-27 benchmark records, opt-in, trusted members, every 10 min (bench_federation.go)
	m.syncBoards(ctx, tok)         // NR-11 shared boards, opt-in, at most every 15 s (federation_boards.go)
	for i, raw := range hb.Commands {
		if i >= fedCommandsPerHeartbeat {
			// SECURITY: bounded work per heartbeat (CWE-770); the rest are not run.
			m.mu.Lock()
			m.counts.Rejected += int64(len(hb.Commands) - i)
			m.mu.Unlock()
			m.audit("command_rejected", "", "", Map{"code": "too_many_commands", "count": len(hb.Commands) - i})
			break
		}
		m.handle(raw, hubID)
	}
	return nil
}

// handle verifies one envelope and dispatches its command.
//
// SECURITY: nothing from an envelope that fails verification is acted on or answered (CWE-345);
// only the allow-listed command types run (NIST AC-6, CWE-269): fed_infer, fed_cancel and, when this
// gateway opted in to receiving experience records, fed_experience, which only stores checked data
// records apart from the gateway's own (experience_share.go), and, when this gateway accepts account
// sign-ins, fed_accounts (the hub's account service and revocations, acceptAccounts). The payload may hold exactly
// command_id, type and the body of that type.
func (m *fedMember) handle(raw []byte, hubID string) {
	cmd, code := m.hubVerifier().verify(raw, hubID, m.now().Unix())
	if code != "" {
		m.mu.Lock()
		m.counts.Rejected++
		m.mu.Unlock()
		m.audit("command_rejected", "", "", Map{"code": code})
		return
	}
	cid, _ := cmd["command_id"].(string)
	typ, _ := cmd["type"].(string)
	if !fedIDRe.MatchString(cid) {
		m.mu.Lock()
		m.counts.Rejected++
		m.mu.Unlock()
		m.audit("command_rejected", "", "", Map{"code": "invalid_argument"})
		return
	}
	body, hasBody := cmd[typ]
	if len(cmd) != 3 || !hasBody {
		m.refuse(cid, "", "invalid_request", "a command holds exactly command_id, type and its body")
		return
	}
	m.mu.Lock()
	left := m.state == "left"
	m.mu.Unlock()
	if left {
		return // the operator left: no command runs and the hub is not answered
	}
	switch typ {
	case "fed_infer":
		m.startInfer(cid, body)
	case "fed_cancel":
		m.cancelRequest(cid, body)
	case "fed_experience":
		m.acceptExperience(cid, body)
	case "fed_accounts":
		m.acceptAccounts(cid, body)
	case "fed_acct_sessions":
		m.acceptAccountSessions(cid, body)
	case "fed_embodied_heads":
		m.acceptEmbodiedHeads(cid, body) // ENW-1, stores checked heads apart (embodied_federation.go)
	case "fed_hub_listings":
		m.acceptHubListings(cid, body) // CSH-15, re-verifies and stores learned listings (hub_federation.go)
	case "fed_bench_records":
		m.acceptBenchRecords(cid, body) // NBS-27, re-verifies and keeps learned records apart (bench_federation.go)
	default:
		m.refuse(cid, "", "unsupported_command", "this member runs only fed_infer, fed_cancel, fed_experience, fed_accounts, fed_acct_sessions, fed_embodied_heads, fed_hub_listings and fed_bench_records")
	}
}

// refuse answers a verified command that will not run and logs it.
func (m *fedMember) refuse(cid, reqID, code, msg string) {
	m.mu.Lock()
	m.counts.Refused++
	m.mu.Unlock()
	m.audit("command_refused", cid, reqID, Map{"code": code})
	out := Map{"command_id": cid, "status": "refused", "error": Map{"code": code, "message": msg}}
	if reqID != "" {
		out["request_id"] = reqID
	}
	m.report(out)
}

// fedInferReq is a validated fed_infer body.
type fedInferReq struct {
	id, model, user string
	msgs            []Map
	opts            Map
	minTrust        Trust
	hubPath         []string // slice 7g: the hubs the request crossed, root first (nil from an older hub)
	// hubSpan is the hub's node.attempt span context ("traceparent"), recorded only as a span
	// link on this member's own trace (tracer.startLinked); zero when the hub sent none.
	hubSpan spanContext
	// attestNonce is the hub's paid-job nonce (NSR-33f); the member signs its answer when it is set.
	attestNonce string
}

// fedInferFields are the only fields a fed_infer body may carry.
var fedInferFields = []string{"request_id", "model", "messages", "options", "stream", "min_trust", "user", "hub_path",
	"traceparent", payFedNonceField}

// parseFedInfer validates a fed_infer body. It returns the request or an error code and message
// for the hub.
//
// SECURITY: allow-lists for every field (CWE-20): unknown fields refused; ids, names and levels
// pattern-checked; messages rebuilt with role and content only, bounded in count and size
// (CWE-770); options through the same checks as client requests (options.go); "private" refused
// (NIST AC-4: private is the hub operator's own machines only).
func parseFedInfer(v any, maxBytes int64) (*fedInferReq, string, string) {
	b, ok := v.(Map)
	if !ok {
		return nil, "invalid_request", "fed_infer must be an object"
	}
	for k := range b {
		if !slices.Contains(fedInferFields, k) {
			return nil, "invalid_request", "fed_infer has an unknown field"
		}
	}
	r := &fedInferReq{}
	r.id, _ = b["request_id"].(string)
	if !fedIDRe.MatchString(r.id) {
		return nil, "invalid_request", "request_id must be 1-64 of [A-Za-z0-9._:-]"
	}
	r.model, _ = b["model"].(string)
	if !modelNameRe.MatchString(r.model) {
		return nil, "invalid_request", "invalid model name"
	}
	if s, has := b["stream"]; has && s != false {
		return nil, "unsupported", "streaming federated requests are not supported yet; send stream false"
	}
	if u, has := b["user"]; has {
		r.user, _ = u.(string)
		if !fedIDRe.MatchString(r.user) {
			return nil, "invalid_request", "user must be 1-64 of [A-Za-z0-9._:-]"
		}
	}
	if tp, has := b["traceparent"]; has {
		// SECURITY: the hub's trace context is parsed strictly (W3C version 00, CWE-20) and only
		// ever becomes a span link, never this member's trace (tracer.startLinked, CWE-345).
		ts, _ := tp.(string)
		if r.hubSpan, ok = parseTraceparent(ts); !ok {
			return nil, "invalid_request", "traceparent must be a W3C trace context (version 00)"
		}
	}
	if an, has := b[payFedNonceField]; has {
		// SECURITY: 32 lower-case hex only (CWE-20); it only becomes part of the string this member signs.
		r.attestNonce, _ = an.(string)
		if !payAttestNonceRe.MatchString(r.attestNonce) {
			return nil, "invalid_request", "attest_nonce must be 32 lower-case hex characters"
		}
	}
	hp, hasPath := b["hub_path"]
	if r.hubPath, ok = parseHubPath(hp, hasPath); !ok {
		return nil, "invalid_request", "hub_path must be 1-4 distinct hub ids"
	}
	lvl, _ := b["min_trust"].(string)
	switch lvl {
	case "trusted":
		r.minTrust = TrustTrusted
	case "public":
		r.minTrust = TrustPublic
	case "private":
		return nil, "private_not_federated", "private requests are never federated"
	default:
		return nil, "invalid_request", "min_trust must be trusted or public"
	}
	l, ok := b["messages"].([]any)
	if !ok || len(l) == 0 || len(l) > fedMaxMessages {
		return nil, "invalid_request", "messages must be a list of 1-256 messages"
	}
	total := int64(0)
	for _, x := range l {
		msg, ok := x.(Map)
		role, _ := msg["role"].(string)
		content, okc := msg["content"].(string)
		if !ok || len(msg) != 2 || !okc || (role != "system" && role != "user" && role != "assistant") {
			return nil, "invalid_request", "each message holds exactly a role (system, user or assistant) and a string content"
		}
		if total += int64(len(content)); total > maxBytes {
			return nil, "too_large", "messages are too large"
		}
		r.msgs = append(r.msgs, Map{"role": role, "content": content})
	}
	r.opts = Map{}
	if o, has := b["options"]; has && o != nil {
		om, ok := o.(Map)
		if !ok {
			return nil, "invalid_request", "options must be an object"
		}
		for k, val := range om {
			if !slices.Contains(optionKeys, k) {
				return nil, "invalid_request", "options has an unknown key"
			}
			r.opts[k] = val
		}
		if msg := checkOptions(r.opts); msg != "" {
			return nil, "invalid_request", msg
		}
	}
	return r, "", ""
}

// startInfer admits a fed_infer request and runs it in the background.
func (m *fedMember) startInfer(cid string, body any) {
	req, code, msg := parseFedInfer(body, m.g.Cfg.MaxBodyBytes)
	if code != "" {
		m.refuse(cid, "", code, msg)
		return
	}
	// SECURITY: a gateway that is also a hub refuses work that crossed it already or crossed
	// four hubs, before admitting it (CWE-835, federation_nested.go).
	if m.g.hub != nil && loops(req.hubPath, m.g.hub.hubID) {
		m.refuse(cid, req.id, fedLoopCode, "the request would loop between federation hubs")
		return
	}
	limit := m.g.Cfg.FederationMaxConcurrent
	perUser := max(1, limit/2)
	m.mu.Lock()
	switch {
	case m.running[req.id] != nil:
		m.mu.Unlock()
		m.refuse(cid, req.id, "duplicate_request", "this request is already running")
		return
	// SECURITY: GATEWAY_FEDERATION_MAX_CONCURRENT, and at most half of it for one hub user, so
	// one user cannot hold every federated slot (CWE-770, NIST SC-5).
	case len(m.running) >= limit || (req.user != "" && m.perUser[req.user] >= perUser):
		m.mu.Unlock()
		m.refuse(cid, req.id, "busy", "the member has no free federation slot")
		return
	}
	timeout := time.Duration(m.g.Cfg.NodeTimeoutSec*float64(time.Second)) + 30*time.Second
	ctx, cancel := context.WithTimeout(m.ctx, timeout)
	j := &fedJob{cancel: cancel, user: req.user}
	m.running[req.id] = j
	if req.user != "" {
		m.perUser[req.user]++
	}
	m.counts.Accepted++
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		m.runInfer(ctx, cid, req, j)
	}()
}

// runInfer runs one admitted request as the federation key and reports the outcome.
func (m *fedMember) runInfer(ctx context.Context, cid string, req *fedInferReq, j *fedJob) {
	started := m.now()
	// SECURITY: effective trust (design 2.4): the request's level, raised to the operator's
	// minimum for federated work, never lowered (NIST AC-4, CWE-200).
	need := stricterTrust(req.minTrust, m.minNode)
	defer func() {
		j.cancel()
		m.mu.Lock()
		delete(m.running, req.id)
		if req.user != "" {
			if m.perUser[req.user]--; m.perUser[req.user] <= 0 {
				delete(m.perUser, req.user)
			}
		}
		m.mu.Unlock()
	}()
	// Tracing (tracing.go): this member's own trace of the federated request, linked to the
	// hub's node.attempt span. Nil (records nothing) when tracing is off or not sampled.
	ctx, sp := m.g.tracer.startLinked(ctx, "federation.request", req.hubSpan)
	sp.setStr("p2p.route", "federation")
	sp.setStr("p2p.request_id", req.id)
	sp.setStr("gen_ai.request.model", req.model)
	fields := Map{"model": cutModel(req.model), "trust": need.String()}
	if req.user != "" {
		fields["user"] = req.user
	}
	finish := func(counter *int64, outcome string, out Map, extra Map) {
		m.mu.Lock()
		*counter++
		m.mu.Unlock()
		fields["outcome"], fields["duration_ms"] = outcome, m.now().Sub(started).Milliseconds()
		for k, v := range extra {
			fields[k] = v
		}
		m.audit("fed_infer", cid, req.id, fields)
		// The span gets fixed words only: the outcome, the gateway's own error code, the job id.
		if outcome == "ok" {
			sp.setStr("p2p.outcome", "ok")
			sp.setStatus(spanStatusOK)
		} else {
			if outcome == "cancelled" {
				sp.setStr("p2p.outcome", "canceled")
			} else {
				sp.setStr("p2p.outcome", "error")
				sp.setStr("p2p.error_code", outcome)
			}
			sp.setStatus(spanStatusError)
		}
		if jid, _ := extra["job_id"].(string); jid != "" {
			sp.setStr("p2p.job_id", jid)
		}
		sp.finish()
		out["command_id"], out["request_id"] = cid, req.id
		m.report(out)
	}
	// SECURITY: the federation key's rate limit and monthly cap, fail closed (enforce, server.go).
	if e := m.g.enforce(m.key); e != nil {
		finish(&m.counts.Failed, e.code, Map{"status": "error", "error": Map{"code": e.code, "message": e.msg}}, nil)
		return
	}
	// Slice 7g: when this gateway is also a hub, its dispatch to its own members appends its id to
	// the path and keeps the upstream user one pseudonymous user.
	ctx = withFedChain(ctx, fedChain{Path: req.hubPath, User: req.user})
	res, jobID, p, k, e := m.g.completeOnce(ctx, m.key, need, req.model, req.msgs, nil, req.opts, false)
	m.mu.Lock()
	cancelled := j.cancelled
	m.mu.Unlock()
	switch {
	case cancelled:
		finish(&m.counts.Cancelled, "cancelled", Map{"status": "cancelled"}, Map{"job_id": jobID})
	case e != nil:
		finish(&m.counts.Failed, e.code, Map{"status": "error", "error": Map{"code": e.code, "message": e.msg}}, Map{"job_id": jobID})
	default:
		ans := fedAnswer(res, req.model, p, k)
		extra := Map{"job_id": jobID, "prompt_tokens": p, "completion_tokens": k}
		m.mu.Lock()
		payAttest := m.hubPayAttest
		m.mu.Unlock()
		if req.attestNonce != "" && payAttest {
			// NSR-33f: sign the exact text and token count sent back, so the hub can owe this operator the price.
			// The audit line is this member's own record of what it signed.
			content, _ := ans["message"].(Map)["content"].(string)
			ans[payFedResultField] = payFedSign(m.priv, req.id, req.attestNonce, req.model, k, content)
			extra["pay_attested"] = true
		}
		finish(&m.counts.Completed, "ok", Map{"status": "ok", "result": ans}, extra)
	}
}

// fedAnswer rebuilds a node answer for the hub from allow-listed fields only.
//
// SECURITY: the node's answer is contributor data (CWE-345); only the assistant text, a known
// done reason and the token counts the member charged go back, with the text cut to 4 MiB at a
// character boundary (CWE-770).
func fedAnswer(res Map, model string, p, k int) Map {
	msg, _ := res["message"].(Map)
	content, _ := msg["content"].(string)
	reason, _ := res["done_reason"].(string)
	if reason != "length" {
		reason = "stop"
	}
	truncated := false
	if len(content) > fedMaxAnswerBytes {
		content, truncated, reason = strings.ToValidUTF8(content[:fedMaxAnswerBytes], ""), true, "length"
	}
	if !utf8.ValidString(content) {
		content = strings.ToValidUTF8(content, "�")
	}
	return Map{"model": model, "message": Map{"role": "assistant", "content": content}, "done_reason": reason,
		"truncated": truncated, "usage": Map{"prompt_tokens": p, "completion_tokens": k}}
}

// cancelRequest handles fed_cancel: it stops the named request if it is running.
func (m *fedMember) cancelRequest(cid string, body any) {
	b, ok := body.(Map)
	id, _ := b["request_id"].(string)
	if !ok || len(b) != 1 || !fedIDRe.MatchString(id) {
		m.refuse(cid, "", "invalid_request", "fed_cancel holds exactly a request_id")
		return
	}
	m.mu.Lock()
	j := m.running[id]
	if j != nil {
		j.cancelled = true
	}
	m.mu.Unlock()
	if j != nil {
		j.cancel() // the node job stops with the request context (node-lifecycle.md)
	}
	m.audit("fed_cancel", cid, id, Map{"found": j != nil})
	m.report(Map{"command_id": cid, "request_id": id, "status": "ok", "result": Map{"cancelled": j != nil}})
}

// report sends one command result to the hub in the background. At most fedReportSlots are in
// flight; beyond that a result is dropped and counted (CWE-770). Nothing is sent after a leave.
func (m *fedMember) report(out Map) {
	select {
	case m.reports <- struct{}{}:
	default:
		m.mu.Lock()
		m.counts.Dropped++
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	go func() {
		defer func() { <-m.reports; m.wg.Done() }()
		m.mu.Lock()
		tok, left := m.session, m.state == "left"
		m.mu.Unlock()
		if left || tok == "" {
			m.mu.Lock()
			m.counts.Dropped++
			m.mu.Unlock()
			return
		}
		st, _, err := m.call(m.ctx, "/v1/member/command_result", tok, out, fedMaxSmallAnswer)
		if err != nil || st/100 != 2 {
			m.mu.Lock()
			m.counts.Dropped++
			m.mu.Unlock()
		}
	}()
}

// capacity builds the record a heartbeat carries: per model the digests and the node counts at
// each level the operator offers, plus free slots and the remaining quota.
//
// SECURITY: counts only, never node ids, names, endpoints or hardware (NIST AC-4, data
// minimisation); the same eligibility as routing and model lists (catalog), so the hub is never
// offered a model routing would refuse; bounded to 256 models (CWE-770).
func (m *fedMember) capacity() Map {
	levels := []Trust{TrustPrivate, TrustTrusted, TrustPublic}
	cum := map[Trust]map[string]int{}
	digests := map[string]map[string]bool{}
	for _, lvl := range levels {
		if !lvl.Meets(m.minNode) {
			continue
		}
		k := &APIKey{ID: fedKeyID, Role: "user", MinTrust: lvl.String(), Models: m.key.Models}
		cum[lvl] = map[string]int{}
		for _, c := range m.g.catalog(k) {
			if c.Providers == 0 {
				continue // ADR-039 M2: only nodes on standby serve it now, so this member offers no capacity for it
			}
			cum[lvl][c.ID] = c.Providers
			if digests[c.ID] == nil {
				digests[c.ID] = map[string]bool{}
			}
			for _, d := range c.Digests {
				digests[c.ID][d] = true
			}
		}
	}
	names := make([]string, 0, len(digests))
	for n := range digests {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > fedMaxModels {
		names = names[:fedMaxModels]
	}
	models := make([]Map, 0, len(names))
	for _, n := range names {
		counts, prev := Map{}, 0
		for _, lvl := range levels { // cumulative counts at or above each level -> exact counts
			if c, ok := cum[lvl]; ok {
				counts[lvl.String()] = c[n] - prev
				prev = c[n]
			}
		}
		ds := make([]string, 0, len(digests[n]))
		for d := range digests[n] {
			ds = append(ds, d)
		}
		sort.Strings(ds)
		models = append(models, Map{"name": n, "digests": ds, "nodes": counts})
	}
	limit := m.g.Cfg.FederationMaxConcurrent
	m.mu.Lock()
	free := limit - len(m.running)
	m.mu.Unlock()
	m.g.mu.Lock()
	free = min(free, m.g.Cfg.MaxConcurrentPerKey-m.g.keyIn[fedKeyID], m.g.Cfg.MaxConcurrentGlobal-m.g.globalIn)
	m.g.mu.Unlock()
	rec := Map{"version": 1, "models": models, "free_slots": max(free, 0), "max_concurrent": limit,
		"min_node_trust": m.minNode.String()}
	m.mu.Lock()
	nested := m.hubNested
	m.mu.Unlock()
	m.mu.Lock()
	acct := m.hubAccounts
	m.mu.Unlock()
	if acct && m.g.Cfg.AccountsAccept == "on" {
		// Phase A2b: only to a hub that announced the field, and only when this gateway accepts
		// sign-ins: the id account tokens name, so the hub can list it and pass on revocations.
		rec["accounts_audience"] = m.g.Cfg.GatewayID
	}
	m.mu.Lock()
	trace, payAttest := m.hubTrace, m.hubPayAttest
	m.mu.Unlock()
	if payAttest {
		// NSR-33f: only to a hub that announced the feature (an older hub refuses unknown fields): this member
		// signs the answer of a paid job with its federation key, so the hub can owe it the price.
		rec[payFedCapacityField] = true
	}
	if trace {
		// Only to a hub that announced the feature (an older hub refuses unknown fields): this
		// member takes a traceparent in fed_infer.
		rec["trace_context"] = true
	}
	if nested {
		// Slice 7g: only to a hub that announced the fields; an older hub refuses unknown fields.
		rec["gateways"], rec["depth"], rec["kind"] = 1, 0, "go"
		if m.g.hub != nil {
			g, d := m.g.hub.nestedFacts()
			rec["gateways"], rec["depth"], rec["kind"] = g, d, "hub"
		}
	}
	m.addShardAdverts(rec) // NR-6 part 2 (federation_shards.go): only to a shards_v1 hub
	p, c, _, err := m.g.Keys.UsedChecked(fedKeyID)
	if err != nil {
		rec["quota_remaining_tokens"], rec["usage_unavailable"] = int64(0), true // fail closed
	} else {
		rec["quota_remaining_tokens"] = max(*m.key.MonthlyCap-p-c, 0)
	}
	return rec
}

// start runs the link in the background (once). It does nothing after a leave.
func (m *fedMember) start() {
	m.once.Do(func() {
		m.mu.Lock()
		left := m.state == "left"
		m.mu.Unlock()
		if left {
			return
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.loop()
		}()
	})
}

// loop keeps the link up: connect, then heartbeat every fedHeartbeatEvery; errors back off
// exponentially up to fedMaxBackoff, with jitter so many members do not retry in step.
func (m *fedMember) loop() {
	backoff := time.Second
	for {
		m.mu.Lock()
		tok, left := m.session, m.state == "left"
		m.mu.Unlock()
		if left || m.ctx.Err() != nil {
			return
		}
		var err error
		if m.offer != nil && m.hubBase() == "" {
			err = m.bindHub(m.ctx) // choose a hub from discovery before anything is sent
		} else if tok == "" {
			err = m.connect(m.ctx)
		} else {
			err = m.heartbeat(m.ctx)
		}
		wait := fedHeartbeatEvery
		switch {
		case err == nil:
			m.noteSuccess()
			backoff = time.Second
			if tok == "" {
				wait = 0 // send the first heartbeat right after joining
			}
		case errors.Is(err, errFedSession):
			wait = 0 // reconnect at once
		default:
			code := err.Error()
			m.mu.Lock()
			changed := m.lastErr != code
			m.lastErr = code
			if m.state == "connected" {
				m.state = "disconnected"
			}
			m.mu.Unlock()
			m.noteFailure(code) // offer mode: after repeated failures, forget the hub and pick again
			if changed {
				m.audit("link_error", "", "", Map{"code": code}) // once per change, not per retry
			}
			r, _ := randUint64() // plan_sign.go; jitter only, so a random-source error just means none
			jitter := time.Duration(r % uint64(backoff/2+1))
			wait, backoff = backoff+jitter, min(backoff*2, fedMaxBackoff)
		}
		if wait > 0 {
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}
}

// leave drops the link now and remembers it: the marker file keeps the gateway out of the
// federation across restarts until the operator removes it. Requests in flight are cancelled.
//
// SECURITY: NIST AC-2(3): leaving is local, immediate and does not depend on the hub; the hub
// is told once, best effort.
func (m *fedMember) leave(by string) (Map, *apiErr) {
	m.mu.Lock()
	if m.state == "left" {
		out := Map{"left": true, "left_at": m.leftAt.UTC().Format(time.RFC3339)}
		m.mu.Unlock()
		return out, nil
	}
	tok, hubID := m.session, m.hubID
	m.state, m.session, m.leftAt = "left", "", m.now()
	jobs := make([]*fedJob, 0, len(m.running))
	for _, j := range m.running {
		j.cancelled = true
		jobs = append(jobs, j)
	}
	leftAt := m.leftAt
	m.mu.Unlock()
	for _, j := range jobs {
		j.cancel()
	}
	if tok != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _, _ = m.call(ctx, "/v1/member/leave", tok, Map{"member_id": m.memberID}, fedMaxSmallAnswer)
		cancel()
	}
	m.stop() // ends the loop and every call still in flight
	rec, _ := json.Marshal(Map{"left_at": leftAt.UTC().Format(time.RFC3339), "hub_id": hubID, "by": by})
	m.audit("left", "", "", Map{"by": by, "cancelled_requests": len(jobs)})
	if err := writeFileAtomic(m.leftFile, rec); err != nil {
		log.Printf("federation: could not write the leave marker; the gateway rejoins on the next restart unless GATEWAY_FEDERATION=off")
		e := newErr(500, "left the federation, but the leave could not be recorded; set GATEWAY_FEDERATION=off before the next restart", "leave_not_recorded")
		return nil, e
	}
	return Map{"left": true, "left_at": leftAt.UTC().Format(time.RFC3339)}, nil
}

// close stops the link and waits (bounded by ctx) for requests and results in flight.
func (m *fedMember) close(ctx context.Context) {
	m.stop()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// status is GET /v1/admin/federation. SECURITY: no token, session or private key (CWE-200).
func (m *fedMember) status() Map {
	p, c, req, err := m.g.Keys.UsedChecked(fedKeyID)
	m.mu.Lock()
	defer m.mu.Unlock()
	out := Map{"enabled": true, "state": m.state, "hub_url": m.hubBase(), "hub_id": m.hubID, "member_id": m.memberID,
		"member_public_key_hex": hex.EncodeToString(m.pub), "in_flight": len(m.running), "counts": m.counts,
		"limits": Map{"max_concurrent": m.g.Cfg.FederationMaxConcurrent, "monthly_tokens": *m.key.MonthlyCap,
			"min_node_trust": m.minNode.String(), "models": m.key.Models}}
	if m.lastErr != "" {
		out["last_error"] = m.lastErr
	}
	if !m.lastHeartbeat.IsZero() {
		out["last_heartbeat_at"] = m.lastHeartbeat.UTC().Format(time.RFC3339)
		out["last_capacity"] = m.lastCapacity
	}
	if m.state == "left" {
		out["left_at"] = m.leftAt.UTC().Format(time.RFC3339)
	}
	if iv := m.inventoryStatusLocked(); iv != nil {
		out["inventory_sync"] = iv
	}
	usage := Map{"prompt_tokens": p, "completion_tokens": c, "requests": req}
	if err != nil {
		usage["unavailable"] = true
	}
	out["usage"] = usage
	return out
}

// audit writes one structured federation record. SECURITY: never prompts, answers, tokens or
// keys (CWE-532); ids from the hub were pattern-checked before they get here (CWE-117), and slog
// escapes every value.
func (m *fedMember) audit(event, cid, reqID string, fields Map) {
	attrs := []any{"event", event}
	if cid != "" {
		attrs = append(attrs, "command_id", cid)
	}
	if reqID != "" {
		attrs = append(attrs, "request_id", reqID)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, fields[k])
	}
	if m.g.log != nil {
		m.g.log.Info("federation", attrs...)
	}
}

// validFixedHub checks the operator-chosen hub address and pinned hub keys.
func validFixedHub(c *Config) error {
	if err := validHubURL(c.FederationURL); err != nil {
		return err
	}
	if len(c.FederationHubKeys) < 1 || len(c.FederationHubKeys) > 2 {
		return errors.New("GATEWAY_FEDERATION_HUB_KEYS must list one or two hub public keys (two only during a rotation)")
	}
	for _, k := range c.FederationHubKeys {
		if b, err := hex.DecodeString(k); err != nil || len(b) != ed25519.PublicKeySize {
			return errors.New("GATEWAY_FEDERATION_HUB_KEYS entries must be 64 hex characters")
		}
	}
	if len(c.FederationHubKeys) == 2 && c.FederationHubKeys[0] == c.FederationHubKeys[1] {
		return errors.New("GATEWAY_FEDERATION_HUB_KEYS lists the same key twice")
	}
	return nil
}

// acceptAccounts handles a verified fed_accounts command (ADR-030 phase A2b): the account service
// beside the hub ("home") and revocations for this gateway's subjects.
//
// SECURITY: refused unless GATEWAY_ACCOUNTS_ACCEPT=on (deny by default, NIST CM-7). The envelope is
// already verified against the pinned hub key (CWE-345). The body may hold exactly home and revoked;
// the home must pass the same checks as GATEWAY_ACCOUNTS_HOMES (https, a 32-byte key; CWE-20,
// CWE-319); an operator-pinned home of the same issuer wins over the hub's. At most 256 revocations,
// each exactly a pairwise subject and a time (CWE-770). Nothing is answered on success.
func (m *fedMember) acceptAccounts(cid string, body any) {
	if m.g.Cfg.AccountsAccept != "on" {
		m.refuse(cid, "", "accounts_off", "this member does not accept account sign-ins")
		return
	}
	b, _ := body.(Map)
	home, _ := b["home"].(Map)
	revs, okR := b["revoked"].([]any)
	iss, _ := home["issuer"].(string)
	key, _ := home["key"].(string)
	if len(b) != 2 || len(home) != 2 || !okR || len(revs) > hubAcctPerCommand || strings.ContainsAny(iss+key, "|,") {
		m.refuse(cid, "", "invalid_request", "invalid fed_accounts body")
		return
	}
	homes, err := parseAccountHomes([]string{iss + "|" + key})
	if err != nil {
		m.refuse(cid, "", "invalid_request", "invalid account service in fed_accounts")
		return
	}
	type rv struct {
		sub string
		at  int64
	}
	ok := make([]rv, 0, len(revs))
	now := m.now()
	for _, x := range revs {
		r, _ := x.(Map)
		sub, _ := r["sub"].(string)
		at, okAt := r["at"].(float64)
		if len(r) != 2 || !acctSubRe.MatchString(sub) || !okAt || at != math.Trunc(at) || at < 0 || at > float64(now.Add(time.Minute).Unix()) {
			m.refuse(cid, "", "invalid_request", "invalid revocation in fed_accounts")
			return
		}
		ok = append(ok, rv{sub, int64(at)})
	}
	if !m.g.setHubAccountHome(homes[0]) {
		m.audit("accounts_home_conflict", cid, "", Map{"issuer": homes[0].issuer})
	}
	for _, r := range ok {
		m.g.revokeAccount(homes[0].issuer, r.sub, r.at, now)
	}
	if len(ok) > 0 {
		m.audit("accounts_revoked", cid, "", Map{"count": len(ok)})
	}
}

// acceptAccountSessions takes a fed_acct_sessions command (PRC-B-39): session revocations for this gateway's subjects,
// from the home the hub announced in fed_accounts.
//
// SECURITY: refused unless GATEWAY_ACCOUNTS_ACCEPT=on; the envelope is verified against the pinned hub key (CWE-345);
// the body is exactly {issuer, revoked}, the issuer must be a home this gateway accepts (pinned or hub-announced),
// at most 256 entries, each exactly a pairwise subject, a pairwise session id and a time (CWE-20, CWE-770).
func (m *fedMember) acceptAccountSessions(cid string, body any) {
	if m.g.Cfg.AccountsAccept != "on" {
		m.refuse(cid, "", "accounts_off", "this member does not accept account sign-ins")
		return
	}
	b, _ := body.(Map)
	iss, _ := b["issuer"].(string)
	revs, okR := b["revoked"].([]any)
	known := false
	for _, h := range m.g.accountHomes() {
		known = known || h.issuer == iss
	}
	if len(b) != 2 || !okR || len(revs) > hubAcctPerCommand || !known {
		m.refuse(cid, "", "invalid_request", "invalid fed_acct_sessions body")
		return
	}
	type rv struct {
		sub, sid string
		at       int64
	}
	ok := make([]rv, 0, len(revs))
	now := m.now()
	for _, x := range revs {
		r, _ := x.(Map)
		sub, _ := r["sub"].(string)
		sid, _ := r["sid"].(string)
		at, okAt := r["at"].(float64)
		if len(r) != 3 || !acctSubRe.MatchString(sub) || !acctSidRe.MatchString(sid) || !okAt || at != math.Trunc(at) || at < 0 || at > float64(now.Add(time.Minute).Unix()) {
			m.refuse(cid, "", "invalid_request", "invalid revocation in fed_acct_sessions")
			return
		}
		ok = append(ok, rv{sub, sid, int64(at)})
	}
	for _, r := range ok {
		m.g.revokeSession(iss, r.sub, r.sid, r.at, now)
	}
	if len(ok) > 0 {
		m.audit("account_sessions_revoked", cid, "", Map{"count": len(ok)})
	}
}
