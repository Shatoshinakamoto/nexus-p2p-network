// upstreams.go — extra upstream sessions of the Go node (ADR-039 phase M1b; NODE-SPEC sections 7 and 10).
//
// Purpose: a node keeps its main gateway session (the top-level gateway_* keys, or the one discovery picked) and may
// open up to max_upstreams-1 more, listed in `upstreams`. Each extra upstream is a gateway or one of the owner's
// Dev-Orchestrators. Every session runs the same hello / sign-in / heartbeat / event protocol as the main one, with
// its own TLS pin, its own node key (by default), its own trust mode and its own work-copy folder. All sessions feed
// the one shared Executor and its Scheduler (scheduler.go), so adding upstreams never adds capacity.
//
// Inputs and trust boundaries: the `upstreams` list comes from the owner's config file (trusted, but validated as
// untrusted input: allow-listed names, URLs, keys and ranges). Each upstream's commands are verified against that
// upstream's own gateway id and public key; a command from one upstream can never name, cancel or read a job of
// another, because executor keys carry the upstream name and incoming job ids may not contain control characters.
//
// Security controls:
//   - CWE-20 / ASVS V5.1: every field allow-listed (name pattern, kind, http(s) URL, 64-hex key, weight 1-100, mode).
//   - NIST AC-6 / CWE-636: Dev-Orchestrator upstreams are refused unless help_dev_orchestrators opts in.
//   - NIST AC-4, SC-4 / CWE-200: per-upstream work-copy folder; sandbox, web and compose runners are not offered to
//     extra upstreams in M1b (a runner is one shared process, so it could mix two upstreams' files). Extra
//     upstreams' copies live in <workspace_root>.upstreams/<name>, outside the main root.
//   - CWE-359 (linkability): separate_node_keys (default true) gives each upstream its own node key, so two
//     upstreams cannot tell they share a computer unless the owner allows it.
//   - CWE-400 / CWE-770 / NIST SC-5: one Executor and one Scheduler for all sessions (scheduler.go).
//
// Dependencies: Go standard library only.
package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// Upstream kinds (the advert `role` values of ADR-039 M0).
const (
	UpstreamKindGateway         = "gateway"
	UpstreamKindDevOrchestrator = "dev-orchestrator"
)

// help_dev_orchestrators values (plan section 5.1). In M1b an explicitly listed Dev-Orchestrator is the owner's own
// choice, so "ask" and "auto" both allow it; they differ once discovery offers Dev-Orchestrators (M3).
const (
	HelpDevOff  = "off"
	HelpDevAsk  = "ask"
	HelpDevAuto = "auto"
)

// upSep separates the upstream name from a job id in executor keys of extra upstreams ("gw2\x1fjob-1"). Incoming job
// ids may not contain control characters (validJobID), so a key can never be forged across upstreams.
const upSep = "\x1f"

// upstreamNameRe allow-lists upstream names: they appear in executor keys, folder names and logs (CWE-22, CWE-117).
var upstreamNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// UpstreamConfig is one extra upstream in `upstreams` (Go node only, ADR-039 M1b).
type UpstreamConfig struct {
	// Name: 1-32 of [a-z0-9-], unique, not "main". Used in logs, executor keys and the work-copy folder name.
	Name string `json:"name"`
	// Kind: "gateway" (default) or "dev-orchestrator" (needs help_dev_orchestrators other than "off").
	Kind string `json:"kind"`
	// GatewayURL, GatewayID, GatewayPublicKeyHex: like the top-level keys, for this upstream.
	GatewayURL          string `json:"gateway_url"`
	GatewayID           string `json:"gateway_id"`
	GatewayPublicKeyHex string `json:"gateway_public_key_hex"`
	// EnrollTokenFile: this upstream's enrollment token (optional; never shared with another upstream).
	EnrollTokenFile string `json:"enroll_token_file"`
	// TLS: this upstream's pin and CA (each upstream is pinned on its own).
	TLS TLSConfig `json:"tls"`
	// GatewayProxy: optional HTTP CONNECT relay for this upstream (https only), like the top-level key.
	GatewayProxy string `json:"gateway_proxy"`
	// Reach: this upstream's own relay dialer (ADR-026 phase 6), like the top-level `reach` key; never inherited.
	Reach ReachConfig `json:"reach"`
	// Weight: parallel mode share, 1-100, default 1.
	Weight int `json:"weight"`
	// Mode: this upstream's trust mode (PUBLIC, PRIVATE, ...); empty = the node's own `mode`.
	Mode string `json:"mode"`
}

// validJobID reports whether a job id from a gateway may be used as (part of) an executor key: non-empty, at most
// 256 bytes, no control characters. SECURITY: keeps one upstream from forging another upstream's key (CWE-20).
func validJobID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

// execKey is the executor key for a job id from upstream up: the bare id for the main upstream (unchanged from
// before M1b), "<up>\x1f<id>" for an extra one. ok is false for an id validJobID refuses.
func execKey(up, id string) (string, bool) {
	if !validJobID(id) {
		return "", false
	}
	if up == "" || up == MainUpstream {
		return id, true
	}
	return up + upSep + id, true
}

// splitExecKey reverses execKey: the upstream and the gateway's own job id.
func splitExecKey(key string) (up, id string) {
	if i := strings.Index(key, upSep); i > 0 {
		return key[:i], key[i+len(upSep):]
	}
	return MainUpstream, key
}

// upstreamNames lists the scheduler's upstreams in order (main first) with their weights.
func upstreamNames(c Config) ([]string, map[string]int) {
	names := []string{MainUpstream}
	w := map[string]int{MainUpstream: c.MainWeight}
	for _, u := range c.Upstreams {
		names = append(names, u.Name)
		w[u.Name] = u.Weight
	}
	return names, w
}

// validateUpstreams checks `upstreams`, `main_weight`, `help_dev_orchestrators` (NODE-SPEC 10). It fills defaults
// (kind gateway, weight 1) in place.
//
// SECURITY: allow-lists every field (CWE-20); refuses Dev-Orchestrators unless opted in (NIST AC-6); refuses two
// upstreams with the same gateway id or URL so one gateway cannot get two sessions and twice the share (CWE-770);
// applies the same TLS and relay rules as the main gateway (CWE-295, CWE-319).
func validateUpstreams(c *Config) error {
	switch c.HelpDevOrchestrators {
	case HelpDevOff, HelpDevAsk, HelpDevAuto:
	default:
		return cfgErr("help_dev_orchestrators must be off, ask or auto")
	}
	// SECURITY: a switch that cannot apply is refused rather than ignored (CWE-1188).
	if c.HelpDevAllowUnverified && c.HelpDevOrchestrators != HelpDevAuto {
		return cfgErr("help_dev_allow_unverified needs help_dev_orchestrators auto")
	}
	// SECURITY: a malformed root key stops the start, never a silent fall-back to the unsigned list (CWE-636).
	if _, err := parseMasterRootKeys(c.MasterRootKeys); err != nil {
		return cfgErr("%s", err.Error())
	}
	if c.MainWeight < 1 || c.MainWeight > MaxUpstreamWeight {
		return cfgErr("main_weight must be 1 to %d", MaxUpstreamWeight)
	}
	if 1+len(c.Upstreams) > c.MaxUpstreams {
		return cfgErr("upstreams: at most max_upstreams-1 (%d) extra upstreams", c.MaxUpstreams-1)
	}
	seenName := map[string]bool{MainUpstream: true}
	seenID := map[string]bool{}
	seenURL := map[string]bool{}
	if c.GatewayID != "" {
		seenID[c.GatewayID] = true
	}
	if c.GatewayURL != "" {
		seenURL[strings.TrimRight(strings.ToLower(c.GatewayURL), "/")] = true
	}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if !upstreamNameRe.MatchString(u.Name) || seenName[u.Name] {
			return cfgErr("upstreams[%d].name must be 1-32 of a-z, 0-9, - and unique (not main)", i)
		}
		seenName[u.Name] = true
		if u.Kind == "" {
			u.Kind = UpstreamKindGateway
		}
		if u.Kind != UpstreamKindGateway && u.Kind != UpstreamKindDevOrchestrator {
			return cfgErr("upstreams[%d].kind must be gateway or dev-orchestrator", i)
		}
		if u.Kind == UpstreamKindDevOrchestrator && c.HelpDevOrchestrators == HelpDevOff {
			return cfgErr("upstreams[%d]: a dev-orchestrator needs help_dev_orchestrators ask or auto", i)
		}
		if u.GatewayID == "" || len(u.GatewayID) > 128 || !validJobID(u.GatewayID) {
			return cfgErr("upstreams[%d].gateway_id is required (1-128 visible characters)", i)
		}
		if !strings.HasPrefix(u.GatewayURL, "http://") && !strings.HasPrefix(u.GatewayURL, "https://") {
			return cfgErr("upstreams[%d].gateway_url must be http(s)", i)
		}
		url := strings.TrimRight(strings.ToLower(u.GatewayURL), "/")
		if seenID[u.GatewayID] || seenURL[url] {
			return cfgErr("upstreams[%d]: the same gateway is listed twice", i)
		}
		seenID[u.GatewayID], seenURL[url] = true, true
		u.GatewayPublicKeyHex = strings.ToLower(u.GatewayPublicKeyHex)
		if !hex64.MatchString(u.GatewayPublicKeyHex) {
			return cfgErr("upstreams[%d].gateway_public_key_hex must be 64 hex chars", i)
		}
		if err := validateTLSConfig(u.GatewayURL, u.TLS); err != nil {
			return cfgErr("upstreams[%d].tls: %v", i, err)
		}
		if u.GatewayProxy != "" {
			// SECURITY: same rule as the main gateway: a relay only with https, so it never sees a token (CWE-319).
			if !strings.HasPrefix(u.GatewayURL, "https://") {
				return cfgErr("upstreams[%d].gateway_proxy needs an https gateway_url", i)
			}
			if _, err := ParseGatewayProxy(u.GatewayProxy); err != nil {
				return cfgErr("upstreams[%d]: %v", i, err)
			}
		}
		if err := validateReach(u.Reach, fmt.Sprintf("upstreams[%d].reach", i), u.GatewayURL, u.GatewayProxy, false); err != nil {
			return err
		}
		if u.Weight == 0 {
			u.Weight = 1
		}
		if u.Weight < 1 || u.Weight > MaxUpstreamWeight {
			return cfgErr("upstreams[%d].weight must be 1 to %d", i, MaxUpstreamWeight)
		}
		if u.Mode != "" && !modes[u.Mode] {
			return cfgErr("upstreams[%d].mode invalid", i)
		}
	}
	return nil
}

// maxUpstreamsFileBytes bounds upstreams_file (eight entries with pins fit in a few KB; CWE-400).
const maxUpstreamsFileBytes = 64 << 10

// loadUpstreamsFile reads upstreams_file (when set) into c.Upstreams and validates the result like an inline list.
//
// SECURITY: size-capped (CWE-400); one JSON array of entries with no unknown field and nothing after it, so a
// mistyped key is an error rather than silently ignored (CWE-20); not together with an inline `upstreams` (CWE-636);
// the result passes validateUpstreams again (fail closed).
func loadUpstreamsFile(c *Config, baseDir string) error {
	if c.UpstreamsFile == "" {
		return nil
	}
	if len(c.Upstreams) > 0 {
		return cfgErr("set either upstreams or upstreams_file, not both")
	}
	path := c.UpstreamsFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return cfgErr("cannot read upstreams_file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxUpstreamsFileBytes+1))
	if err != nil || len(data) > maxUpstreamsFileBytes {
		return cfgErr("upstreams_file must be at most 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(ownfile.NoBOM(data)))
	dec.DisallowUnknownFields()
	var list []UpstreamConfig
	if err := dec.Decode(&list); err != nil || dec.More() {
		return cfgErr("upstreams_file must be one JSON array of upstreams")
	}
	c.Upstreams = list
	// PRC-B-38: the reach mode ceiling applies to upstreams_file entries too (reach_mode.go).
	if err := applyUpstreamReachMode(c); err != nil {
		return err
	}
	if err := validateUpstreams(c); err != nil {
		return err
	}
	resolveUpstreamPaths(c, filepath.Dir(path))
	return nil
}

// resolveUpstreamPaths makes an extra upstream's relative file paths relative to the config folder (LoadConfig).
func resolveUpstreamPaths(c *Config, baseDir string) {
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		for _, p := range []*string{&u.EnrollTokenFile, &u.TLS.CAFile, &u.TLS.ClientCertFile, &u.TLS.ClientKeyFile,
			&u.Reach.DialerKeyFile} {
			if *p != "" && !filepath.IsAbs(*p) {
				*p = filepath.Join(baseDir, *p)
			}
		}
	}
}

// upstreamConfig is the config of the session for extra upstream u, derived from the main config.
//
// SECURITY: the extra session gets only what it needs: its own gateway, pin, enrollment token, trust mode and work
// folder; its own node key unless separate_node_keys is false (CWE-359); no status server (the main one reports for
// all), no discovery, no sandbox / web / compose runner (one shared runner could mix upstreams' files, CWE-200), and
// no main-only enrollment token value from an embedder.
func upstreamConfig(main Config, u UpstreamConfig, workspaceRoot string) Config {
	c := main
	c.GatewayURL, c.GatewayID, c.GatewayPublicKeyHex = u.GatewayURL, u.GatewayID, u.GatewayPublicKeyHex
	c.EnrollTokenFile, c.EnrollTokenValue = u.EnrollTokenFile, ""
	// SECURITY: the main gateway's relays never carry another upstream's connection (CWE-441).
	c.TLS, c.GatewayProxy, c.Reach = u.TLS, u.GatewayProxy, u.Reach
	if u.Mode != "" {
		c.Mode = u.Mode
	}
	if main.SeparateNodeKeys == nil || *main.SeparateNodeKeys {
		c.IdentityKeyFile = main.IdentityKeyFile + "." + u.Name
	}
	// SECURITY: a sibling of the main root, never inside it: inside, the main gateway could name the folder as a
	// workspace id (it matches the id pattern) and read or prune another upstream's copies (CWE-22, CWE-200).
	if workspaceRoot != "" { // "" = no project copies, for no gateway
		c.WorkspaceRoot = filepath.Join(workspaceRoot+".upstreams", u.Name)
	}
	c.StatusListen, c.Discovery = "", "off"
	c.SandboxSocket, c.SandboxAddr, c.WebSocket, c.ComposeSocket = "", "", "", ""
	c.Upstreams = nil
	// Idle-time self-training stays with the main session: its idle checks read the whole computer.
	c.SelfTraining.Enabled = false
	return c
}

// newUpstreamSessions builds one Node per extra upstream that shares the main node's backend, executor, model lock
// and activity list. Called by NewNode after the main session is built.
func newUpstreamSessions(m *Node, workspaceRoot string) error {
	for _, u := range m.Cfg.Upstreams {
		cfg := upstreamConfig(m.Cfg, u, workspaceRoot)
		s, err := newSession(cfg, m.Ol, m.platform)
		if err != nil {
			return fmt.Errorf("upstream %s: %w", u.Name, err)
		}
		s.up, s.parent = u.Name, m
		s.Exec, s.modelMu, s.act = m.Exec, m.modelMu, m.act
		s.parity = m.parity // ADR-038 E3: one pass list for every session of this node
		m.Exec.RegisterEmit(u.Name, s.postEvent)
		m.subs = append(m.subs, s)
	}
	return nil
}

// runUpstreams starts every extra session's loop. Each returns when the main node shuts it down; the main node then
// drains the shared executor once for all of them.
func (n *Node) runUpstreams() {
	for _, s := range n.subs {
		n.subWG.Add(1)
		go func(s *Node) {
			defer n.subWG.Done()
			if code := s.Run(false); code != 0 {
				fmt.Fprintf(os.Stderr, "upstream %s: session ended (%d)\n", s.up, code)
			}
		}(s)
	}
}

// Upstream is this session's scheduler name ("main" for the main gateway).
func (n *Node) Upstream() string {
	if n.up == "" {
		return MainUpstream
	}
	return n.up
}

// Sessions lists the extra upstream sessions (tests and the status page).
func (n *Node) Sessions() []*Node { return n.subs }

// upstreamStatus is one upstream in the loopback status: the scheduler's counts plus its kind and gateway id from the
// owner's config (ADR-039 M4). No token, key or URL path beyond the configured gateway id (CWE-200).
type upstreamStatus struct {
	UpstreamState
	Kind      string `json:"kind"`
	GatewayID string `json:"gateway_id"`
	// KeyExchange is Client.KeyExchange of this upstream's session (SHP-N3): a fixed word, or "".
	KeyExchange string `json:"key_exchange"`
}

// upstreamStates lists the main upstream and every extra one, in scheduler order, for Status.
func (n *Node) upstreamStates() []upstreamStatus {
	kinds, ids := map[string]string{MainUpstream: UpstreamKindGateway}, map[string]string{MainUpstream: n.Cfg.GatewayID}
	for _, u := range n.Cfg.Upstreams {
		kinds[u.Name], ids[u.Name] = u.Kind, u.GatewayID
	}
	kex := map[string]string{MainUpstream: n.gw.KeyExchange()}
	for _, s := range n.subs {
		kex[s.up] = s.gw.KeyExchange()
	}
	out := []upstreamStatus{}
	if n.Exec == nil || n.Exec.Sched == nil {
		return out
	}
	for _, st := range n.Exec.Sched.States() {
		out = append(out, upstreamStatus{UpstreamState: st, Kind: kinds[st.Name], GatewayID: ids[st.Name], KeyExchange: kex[st.Name]})
	}
	return out
}
