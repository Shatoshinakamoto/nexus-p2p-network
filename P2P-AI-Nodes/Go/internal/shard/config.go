// Package shard is the head side of a split ("sharded") model session started by the gateway (S5 of the sharded
// GPU plan, docs/features/split-sessions.md).
//
// Purpose: a model too big for one machine runs as two stages of the C++ runtime (P2P-AI-Distributed/CPP): the
// tail (p2p_stage_worker, long-running) on one machine and the head (p2p_stage_head) on another. By default the
// head is resident (head.mode "resident", resident.go): one p2p_stage_head --mode serve keeps its layers loaded and
// gets each request on stdin; head.mode "per_request" runs one head per prompt (runner.go). p2pshard runs next to the head: it registers with the gateway as a "distributed" node for one model,
// answers the gateway's signed Ollama-style /api/chat requests, and for each one hands p2p_stage_head the
// single-use execution plan the gateway signed for that request (X-P2P-Plan header) and the chat turns as a
// ChatML prompt file.
//
// Inputs / trust boundaries:
//   - Config file (operator-owned JSON, this file): paths, the head's flags, the gateway address. Parsed strictly.
//   - Requests from the network: accepted only with a valid gateway HMAC signature (X-P2P-Signature over
//     timestamp, nonce and body, shared GATEWAY_SIGNING_KEY), a fresh timestamp and an unused nonce. Everything
//     inside is still validated (model name, roles, sizes) before the head runs.
//   - The plan header is only passed on: p2p_stage_head verifies its Ed25519 signature against the pinned gateway
//     key, and the tail enforces single use.
//   - p2p_stage_head's output is model text (untrusted, already filtered of control characters by the head).
//
// Security controls: deny by default (no signature, no work; NIST AC-3, IA-3); replay window and nonce cache
// (CWE-294); bounded bodies, prompts, outputs and run time (CWE-400, CWE-770); no shell, fixed argument vector
// (CWE-78); prompt and plan written to an owner-only temp dir and removed after (CWE-377, CWE-532); the prompt is
// never on the command line (CWE-214) and never logged; one run at a time, others get 429 (NIST SC-5); internal
// errors are not returned to the caller (CWE-209). Dependencies: Go standard library only.
package shard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// Limits. SECURITY: every input has a bound (CWE-400, CWE-770).
const (
	MaxConfigBytes   = 64 * 1024
	MaxSecretBytes   = 4096
	MaxBodyBytes     = 2 << 20  // one chat request from the gateway
	MaxPromptBytes   = 1 << 20  // p2p_stage_head's prompt-file cap (kMaxPromptBytes)
	MaxPlanB64Bytes  = 32 << 10 // p2p_stage_head's plan-file cap (kMaxPlanFileBytes)
	MaxOutputBytes   = 4 << 20  // stdout of one head run
	MaxStderrBytes   = 64 << 10 // kept for the log summary only
	MaxTurns         = 512
	MaxWaiting       = 8   // requests that may wait for the busy head
	MaxNextPeers     = 64  // entries of head.next (the head's own cap)
	SignatureWindowS = 300 // accepted clock difference to the gateway, seconds
)

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	modelRe  = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{1,256}$`)
	hexRe    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	peerRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	gwIDRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	domainRe = regexp.MustCompile(`^[a-z0-9._-]{1,255}$`)
	layersRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,5}):([1-9][0-9]{0,5})$`)
)

// Head holds the p2p_stage_head flags p2pshard passes on every run (docs/commands/p2p-stage-head.md).
type Head struct {
	Binary          string   `json:"binary"`
	Connect         string   `json:"connect"`
	CA              string   `json:"ca"`
	Cert            string   `json:"cert"`
	Key             string   `json:"key"`
	CRL             string   `json:"crl"`
	TrustDomain     string   `json:"trust_domain"`
	PeerID          string   `json:"peer_id"`
	IdentitySeed    string   `json:"identity_seed"`
	Trust           string   `json:"trust"`
	TrustedGateways []string `json:"trusted_gateways"`
	Backend         string   `json:"backend"`
	GPUDevice       int      `json:"gpu_device"`
	NCtx            int      `json:"n_ctx"`
	Threads         int      `json:"threads"`
	RecvTimeoutMS   int      `json:"recv_timeout_ms"`
	// Mode: "resident" (default) keeps one head running with its layers loaded (p2p_stage_head --mode serve);
	// "per_request" starts a new head for every request, which reloads the layers each time.
	Mode string `json:"mode"`
	// Layers "BEGIN:END" (resident only): the head's layer range, loaded at start so the first answer is fast.
	// Must equal the head stage of the gateway's pipeline; empty = load with the first request.
	Layers string `json:"layers"`
	// LoadTimeoutS bounds the resident head's start and layer load, seconds (10-3600, default 900).
	LoadTimeoutS int `json:"load_timeout_s"`
	// Engine is the head's stage engine (ADR-038 E5): "cpp" (default, P2P-AI-Distributed p2p_stage_head) or
	// "nexus" (NEXUS Engine `nexus-runtime stage head`, same flags and protocol). p2pshard advertises it to the
	// gateway as stage_engines. `p2pshard serve --engine` overrides it.
	Engine string `json:"engine"`
	// Next is the head's address book for stage 1: peer id -> "IPV4:PORT". The signed plan names the peer, this file
	// says where it is, so one head can use more than one second stage (a spare, or the pipeline's check_stages).
	// Connect may then be empty. cpp engine only.
	Next map[string]string `json:"next"`
	// ActivationCodec is how hidden states travel: "" or "none", "lz4", "zstd", "adaptive" or "f16" (half size, tiny
	// rounding; every stage must be a version that speaks stage protocol 2). cpp engine only.
	ActivationCodec string `json:"activation_codec"`
}

// Stage engines (closed allow-list, CWE-20).
const (
	EngineCPP   = "cpp"
	EngineNexus = "nexus"
)

// HeadCommand returns the program and the leading arguments for the head: p2p_stage_head itself for cpp, or
// `nexus-runtime stage head` for nexus. SECURITY: fixed words plus the validated config path (CWE-78, CWE-88).
func (c *Config) HeadCommand() (string, []string) {
	if c.Head.Engine == EngineNexus {
		return c.Head.Binary, []string{"stage", "head"}
	}
	return c.Head.Binary, nil
}

// Model names the one model this head serves.
type Model struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Config is the p2pshard configuration file (docs/configuration/p2pshard.md).
type Config struct {
	Name            string `json:"name"`
	Listen          string `json:"listen"`
	Endpoint        string `json:"endpoint"`
	TLSCert         string `json:"tls_cert"`
	TLSKey          string `json:"tls_key"`
	GatewayURL      string `json:"gateway_url"`
	GatewayCA       string `json:"gateway_ca"`
	EnrollTokenFile string `json:"enroll_token_file"`
	SigningKeyFile  string `json:"signing_key_file"`
	Model           Model  `json:"model"`
	Head            Head   `json:"head"`
	MaxNewTokens    int    `json:"max_new_tokens"`
	RunTimeoutS     int    `json:"run_timeout_s"`
	// QueueWaitS is how long a request waits for the one head when it is busy, seconds (0-300, default 30, 0 = refuse
	// at once so the gateway tries another head). At most MaxWaiting requests wait, first come, first served.
	QueueWaitS *int    `json:"queue_wait_s"`
	VRAMGB     float64 `json:"vram_gb"`
	RAMGB      float64 `json:"ram_gb"`
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (*Config, error) {
	return LoadConfigEngine(path, "")
}

// LoadConfigEngine is LoadConfig with an optional head.engine override ("" = keep the file's; `p2pshard --engine`).
// The override is applied before defaults and validation, so it is checked like the file's own value (CWE-20).
func LoadConfigEngine(path, engine string) (*Config, error) {
	raw, err := readBounded(path, MaxConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return parseConfig(raw, engine)
}

// ParseConfig decodes raw strictly (unknown fields, trailing data refused), fills defaults and validates every
// field. SECURITY: fail closed on any problem (NIST CM-6, CWE-20).
func ParseConfig(raw []byte) (*Config, error) { return parseConfig(raw, "") }

// parseConfig is ParseConfig with an optional head.engine override (see LoadConfigEngine).
func parseConfig(raw []byte, engine string) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(ownfile.NoBOM(raw)))
	dec.DisallowUnknownFields()
	c := &Config{}
	if err := dec.Decode(c); err != nil {
		return nil, errors.New("config: not valid JSON of the expected shape (see docs/configuration/p2pshard.md)")
	}
	if dec.More() {
		return nil, errors.New("config: data after the JSON object")
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:11500"
	}
	if engine != "" {
		c.Head.Engine = engine
	}
	if c.Head.Engine == "" {
		c.Head.Engine = EngineCPP
	}
	if c.Head.Binary == "" {
		c.Head.Binary = "p2p_stage_head"
		if c.Head.Engine == EngineNexus {
			c.Head.Binary = "nexus-runtime"
		}
	}
	if c.Head.Backend == "" {
		c.Head.Backend = "cpu"
	}
	if c.Head.NCtx == 0 {
		c.Head.NCtx = 4096
	}
	if c.Head.RecvTimeoutMS == 0 {
		c.Head.RecvTimeoutMS = 120000
	}
	if c.Head.Mode == "" {
		c.Head.Mode = "resident"
	}
	if c.Head.LoadTimeoutS == 0 {
		c.Head.LoadTimeoutS = 900
	}
	if c.MaxNewTokens == 0 {
		c.MaxNewTokens = 512
	}
	if c.QueueWaitS == nil {
		wait := 30
		c.QueueWaitS = &wait
	}
	if c.RunTimeoutS == 0 {
		c.RunTimeoutS = 900
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	bad := func(field, why string) error { return fmt.Errorf("config: %s %s", field, why) }
	switch {
	case !nameRe.MatchString(c.Name):
		return bad("name", "must match [A-Za-z0-9._-]{1,64} (the gateway pipeline's head_node)")
	case !modelRe.MatchString(c.Model.Name):
		return bad("model.name", "must be the model name clients ask for")
	case c.Model.Path == "":
		return bad("model.path", "is required")
	case !hexRe.MatchString(c.Model.SHA256):
		return bad("model.sha256", "must be 64 hex characters")
	case c.EnrollTokenFile == "" || c.SigningKeyFile == "":
		return bad("enroll_token_file and signing_key_file", "are required")
	case (c.TLSCert == "") != (c.TLSKey == ""):
		return bad("tls_cert and tls_key", "must be set together")
	case c.MaxNewTokens < 1 || c.MaxNewTokens > 4096:
		return bad("max_new_tokens", "must be 1-4096")
	case c.RunTimeoutS < 10 || c.RunTimeoutS > 3600:
		return bad("run_timeout_s", "must be 10-3600")
	case *c.QueueWaitS < 0 || *c.QueueWaitS > 300:
		return bad("queue_wait_s", "must be 0-300")
	case c.VRAMGB < 0 || c.VRAMGB > 4096 || c.RAMGB < 0 || c.RAMGB > 65536:
		return bad("vram_gb/ram_gb", "out of range")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return bad("listen", "must be HOST:PORT")
	}
	for _, u := range []struct{ field, v string }{{"gateway_url", c.GatewayURL}, {"endpoint", c.Endpoint}} {
		p, err := url.Parse(u.v)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" || p.User != nil ||
			(p.Path != "" && p.Path != "/") || p.RawQuery != "" || p.Fragment != "" {
			return bad(u.field, "must be an http(s)://host[:port] URL without user info, path or query")
		}
	}
	h := c.Head
	switch {
	case h.Binary == "":
		return bad("head.binary", "is required")
	case h.Connect == "" && len(h.Next) == 0:
		return bad("head.connect", "or head.next is required (the next stage's IPV4:PORT)")
	case len(h.Next) > MaxNextPeers:
		return bad("head.next", "must list at most 64 peers")
	case h.Engine == EngineNexus && (len(h.Next) > 0 || h.ActivationCodec != ""):
		return bad("head.next and head.activation_codec", "need head.engine cpp")
	case h.CA == "" || h.Cert == "" || h.Key == "" || h.IdentitySeed == "" || h.Trust == "":
		return bad("head.ca/cert/key/identity_seed/trust", "are required")
	case !peerRe.MatchString(h.PeerID):
		return bad("head.peer_id", "must match [A-Za-z0-9._-]{1,128} (stage 0 of the pipeline)")
	case len(h.TrustedGateways) == 0 || len(h.TrustedGateways) > 16:
		return bad("head.trusted_gateways", "must list 1-16 gateway ids")
	case h.TrustDomain != "" && !domainRe.MatchString(h.TrustDomain):
		return bad("head.trust_domain", "must match [a-z0-9._-]{1,255}")
	case h.GPUDevice < 0 || h.GPUDevice > 63:
		return bad("head.gpu_device", "must be 0-63")
	case h.NCtx < 16 || h.NCtx > 32768:
		return bad("head.n_ctx", "must be 16-32768")
	case h.Threads < 0 || h.Threads > 1024:
		return bad("head.threads", "must be 0-1024")
	case h.RecvTimeoutMS < 100 || h.RecvTimeoutMS > 600000:
		return bad("head.recv_timeout_ms", "must be 100-600000")
	case h.Mode != "resident" && h.Mode != "per_request":
		return bad("head.mode", "must be resident or per_request")
	case h.Layers != "" && (h.Mode != "resident" || !validLayers(h.Layers)):
		return bad("head.layers", "must be BEGIN:END with BEGIN < END, resident mode only")
	case h.LoadTimeoutS < 10 || h.LoadTimeoutS > 3600:
		return bad("head.load_timeout_s", "must be 10-3600")
	case h.Engine != EngineCPP && h.Engine != EngineNexus:
		return bad("head.engine", "must be cpp or nexus")
	case h.Engine == EngineNexus && h.Backend != "cpu":
		// The NEXUS stage runs on the CPU only for now (its --backend accepts cpu); refuse here, not at the first request.
		return bad("head.backend", "must be cpu with head.engine nexus")
	}
	switch h.Backend {
	case "cpu", "vulkan", "rocm", "hip", "cuda", "metal":
	default:
		return bad("head.backend", "must be cpu, vulkan, rocm, hip, cuda or metal")
	}
	switch h.ActivationCodec {
	case "", "none", "lz4", "zstd", "adaptive", "f16":
	default:
		return bad("head.activation_codec", "must be none, lz4, zstd, adaptive or f16")
	}
	for peer, addr := range h.Next {
		// SECURITY: an operator's address book of literal IPv4 addresses, no names to resolve (CWE-918, CWE-350).
		if ap, err := netip.ParseAddrPort(addr); !peerRe.MatchString(peer) || peer == h.PeerID || err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
			return bad("head.next", "must map other peer ids to IPV4:PORT")
		}
	}
	for _, g := range h.TrustedGateways {
		if !gwIDRe.MatchString(g) {
			return bad("head.trusted_gateways", "entries must match [A-Za-z0-9._:-]{1,128}")
		}
	}
	return nil
}

// validLayers accepts "BEGIN:END", decimal without leading zeros, 0 <= BEGIN < END <= 100000 (the head's rule).
func validLayers(v string) bool {
	m := layersRe.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	b, err1 := strconv.Atoi(m[1])
	e, err2 := strconv.Atoi(m[2])
	return err1 == nil && err2 == nil && b < e && e <= 100000
}

// readBounded reads a regular file of at most max bytes.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open " + path)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New(path + " is not a regular file")
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	var b bytes.Buffer
	if _, err := b.ReadFrom(f); err != nil {
		return nil, errors.New("cannot read " + path)
	}
	if int64(b.Len()) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return b.Bytes(), nil
}

// ReadSecret reads a secret file (one value, surrounding whitespace trimmed). SECURITY: bounded; on POSIX the file
// must not be readable by group or others (CWE-732, secretPermsOK); the value is never logged (CWE-532).
func ReadSecret(path string) (string, error) {
	if err := secretPermsOK(path); err != nil {
		return "", err
	}
	b, err := readBounded(path, MaxSecretBytes)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "", errors.New(path + " must hold exactly one value")
	}
	return s, nil
}
