package gateway

// routing_presets.go — NR-13 / RS-2d (P2P-AI docs/brainstorm/18 section 5, page 08 section 4.5): the gateway side of
// the routing studio. The studio in the private master repository (master/web/src/studio/routing.ts buildProfile) builds a
// "p2p-ai-routing-preset": the two routing request headers plus the GATEWAY_* fabric settings they need. Until now
// a preset lived only in the operator's browser. With GATEWAY_ROUTING_PROFILES=on (default off) a gateway can:
//
//	POST   /v1/admin/routing/profiles/check    dry run ("propose"): is this preset valid here, and what would it change?
//	POST   /v1/admin/routing/profiles/{name}   validate, then store it under name ("apply" of the preset record only)
//	GET    /v1/admin/routing/profiles          list stored presets (name, target, sha256, saved_at)
//	GET    /v1/admin/routing/profiles/{name}   one stored preset with a fresh check against this gateway
//	DELETE /v1/admin/routing/profiles/{name}   remove it
//
// What it does NOT do: it never changes the running gateway's settings or routes. Settings come from the environment
// at start; the check answer lists the GATEWAY_* lines that differ from this gateway, and the operator applies them
// with a restart. Callers send the stored headers themselves. Who may call which route is decided before dispatch
// by admin scopes (RS-2a, admin_scopes.go, GATEWAY_ADMIN_SCOPES=on): admin_observe may only GET, admin_propose may
// also POST the check (a dry run), and storing or deleting needs a full admin key (apply) (NIST AC-6, CWE-269).
//
// Validation reuses the gateway's own checks, so a preset the check accepts is exactly what the gateway accepts:
// parseEnginePolicy (engine_routing.go), parseRoute / parseRunRoute against this gateway's tiers (route_ladder.go,
// run_route.go) and fabricConfigFromEnv + validate (nexus_fabric_config.go). routing_profile.go (the licence lane
// profile, owned by the licence work) is a different document and is not touched.
//
// Inputs / trust boundary: admin requests (adminGuard checked the key before dispatch). Preset JSON is operator text
// and is treated as untrusted.
// Security controls:
//   - closed shape (CWE-20): DisallowUnknownFields, fixed kind and version, target chat|run, only the two routing
//     headers, only the GATEWAY_* keys the studio writes, at most 16 settings lines and 4 warnings from a fixed list,
//     no control characters anywhere (CWE-93, CWE-117);
//   - bounded (CWE-400, CWE-770): 16 KiB body, 32 stored presets, names ^[a-z0-9][a-z0-9-]{0,47}$ (no path, CWE-22);
//   - fail closed: an unreadable presets file makes every route answer 503 and is never overwritten;
//   - the store is a record: storing a preset grants nothing and routes nothing (NIST AC-6); deletions and stores
//     are admin writes, so admin_observe.go audits them (NIST AU-2);
//   - persistence (optional GATEWAY_ROUTING_PROFILES_FILE) is owner-only and atomic (writeFileAtomic, CWE-732).
// Dependencies: Go standard library only.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	presetKind        = "p2p-ai-routing-preset"
	presetVersion     = 1
	presetMaxBody     = 16 << 10
	presetMaxStored   = 32
	presetMaxEnvLines = 16
	presetMaxWarnings = 4
	presetFileMax     = presetMaxStored*presetMaxBody + 4096
	presetsRoute      = "/v1/admin/routing/profiles"
)

var presetNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// presetEnvKeys are the GATEWAY_* settings a preset may carry (the studio's fabricEnv output). Anything else is
// refused, so a preset can never smuggle an unrelated setting into an operator's environment file.
var presetEnvKeys = map[string]bool{
	"ENGINE_ROUTING": true, "AUTO_CLUSTERS": true, "FIT_ROUTING": true,
	"CLUSTER_SIZE_OLLAMA": true, "CLUSTER_SIZE_NEXUS": true, "CLUSTER_SIZE_MIXED": true, "CLUSTER_SIZE_TOOLS": true,
	"CLUSTER_SIZE_TOTAL": true, "CLUSTER_MERGE_BELOW": true, "CLUSTER_MERGE_AFTER": true, "CLUSTER_MAX_SHARDS": true,
	"CLUSTER_REBALANCE_SEC": true,
}

// presetWarnings are the warning words the studio may put in a preset; the gateway recomputes its own anyway.
var presetWarnings = map[string]bool{"headers_need_GATEWAY_ENGINE_ROUTING=auto": true, "shadow_mode_records_only": true}

// routingPreset is the closed shape of a studio preset.
type routingPreset struct {
	Kind       string            `json:"kind"`
	Version    int               `json:"version"`
	Target     string            `json:"target"`
	Headers    map[string]string `json:"headers"`
	GatewayEnv []string          `json:"gateway_env"`
	Warnings   []string          `json:"warnings"`
}

// storedPreset is one saved preset.
type storedPreset struct {
	Preset  routingPreset `json:"preset"`
	SHA256  string        `json:"sha256"`
	SavedAt int64         `json:"saved_at"`
}

// presetStore keeps the saved presets (guarded by mu).
type presetStore struct {
	mu      sync.Mutex
	file    string
	items   map[string]*storedPreset
	loadErr error
}

// presetsOn reports whether GATEWAY_ROUTING_PROFILES=on.
func (f FabricConfig) presetsOn() bool { return f.RoutingProfiles == "on" }

// routingPresets returns the store, loading the file once; nil when the feature is off.
func (g *Gateway) routingPresets() *presetStore {
	if !g.Cfg.Fabric.presetsOn() {
		return nil
	}
	g.presetsOnce.Do(func() { g.presets = loadPresetStore(g.Cfg.Fabric.RoutingProfilesFile) })
	return g.presets
}

// loadPresetStore reads file (when set). A missing file starts empty; any other problem is kept as loadErr.
func loadPresetStore(file string) *presetStore {
	s := &presetStore{file: file, items: map[string]*storedPreset{}}
	if file == "" {
		return s
	}
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return s
	}
	if err != nil {
		s.loadErr = err
		return s
	}
	defer f.Close()
	// SECURITY: bounded read (CWE-400); one byte past the cap means too big.
	raw, err := io.ReadAll(io.LimitReader(f, presetFileMax+1))
	if err != nil || len(raw) > presetFileMax {
		s.loadErr = errors.New("routing profiles file is unreadable or too big")
		return s
	}
	var items map[string]*storedPreset
	if err := json.Unmarshal(raw, &items); err != nil || len(items) > presetMaxStored {
		s.loadErr = errors.New("routing profiles file is not valid")
		return s
	}
	for name, it := range items {
		// SECURITY: a file edited by hand passes the same checks as a request (CWE-20).
		if it == nil || !presetNameRe.MatchString(name) || shapeErr(it.Preset) != "" {
			s.loadErr = errors.New("routing profiles file holds an invalid preset")
			return s
		}
	}
	s.items = items
	return s
}

// saveLocked writes the store atomically (caller holds mu). No file = memory only.
func (s *presetStore) saveLocked() error {
	if s.file == "" {
		return nil
	}
	raw, err := json.Marshal(s.items)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.file, raw)
}

// decodePreset parses a request body into a preset with the closed shape. It returns a fixed message on error and
// never echoes the input (CWE-209).
func decodePreset(body []byte) (routingPreset, string) {
	var p routingPreset
	// SECURITY: control characters anywhere are refused before decoding; JSON escapes are caught by shapeErr below.
	for _, c := range body {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return p, "preset contains control characters"
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields() // SECURITY: closed shape (CWE-20)
	if err := dec.Decode(&p); err != nil || dec.More() {
		return p, "preset is not a p2p-ai-routing-preset JSON object"
	}
	if msg := shapeErr(p); msg != "" {
		return p, msg
	}
	return p, ""
}

// shapeErr checks the fixed parts of a preset (no gateway state involved).
func shapeErr(p routingPreset) string {
	switch {
	case p.Kind != presetKind || p.Version != presetVersion:
		return "kind must be p2p-ai-routing-preset and version 1"
	case p.Target != "chat" && p.Target != "run":
		return "target must be chat or run"
	case len(p.Headers) > 2:
		return "headers may hold only X-P2P-Engine-Policy and X-P2P-Route"
	case len(p.GatewayEnv) > presetMaxEnvLines:
		return "gateway_env has too many lines"
	case len(p.Warnings) > presetMaxWarnings:
		return "warnings has too many entries"
	}
	for k, v := range p.Headers {
		if k != "X-P2P-Engine-Policy" && k != "X-P2P-Route" {
			return "headers may hold only X-P2P-Engine-Policy and X-P2P-Route"
		}
		if hasCtl(v) || len(v) > maxRouteHeader {
			return "a header value is not valid" // SECURITY: no CR/LF header injection (CWE-113)
		}
	}
	for _, w := range p.Warnings {
		if !presetWarnings[w] {
			return "warnings holds an unknown word"
		}
	}
	seen := map[string]bool{}
	for _, line := range p.GatewayEnv {
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimPrefix(k, "GATEWAY_")
		if !ok || !strings.HasPrefix(line, "GATEWAY_") || !presetEnvKeys[k] || seen[k] || hasCtl(v) || len(v) > 32 {
			return "gateway_env lines must be GATEWAY_KEY=value for the studio's routing settings, each once"
		}
		seen[k] = true
	}
	return ""
}

// hasCtl reports control characters (CWE-93, CWE-117).
func hasCtl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// checkPreset is the dry run: the problems that make the gateway refuse the preset (empty = valid here) and notes
// on what it would change on this gateway. It reads only configuration and the tier list.
func (g *Gateway) checkPreset(p routingPreset) (problems, notes []string) {
	problems, notes = []string{}, []string{}
	if pol, ok := p.Headers["X-P2P-Engine-Policy"]; ok {
		if _, valid := parseEnginePolicy(pol); !valid || pol == "" {
			problems = append(problems, "X-P2P-Engine-Policy is not a policy this gateway knows")
		}
	}
	if rt, ok := p.Headers["X-P2P-Route"]; ok {
		tiers := g.Reg.TiersInOrder()
		var msg string
		if p.Target == "run" {
			_, _, _, msg = parseRunRoute(rt, tiers)
		} else {
			known := map[string]bool{}
			for _, t := range tiers {
				known[t] = true
			}
			_, msg = parseRoute(rt, known)
		}
		if rt == "" {
			msg = "X-P2P-Route is empty"
		}
		if msg != "" {
			problems = append(problems, msg) // the gateway's own fixed refusal text, never the input
		}
	}
	env := map[string]string{}
	for _, line := range p.GatewayEnv {
		k, v, _ := strings.Cut(line, "=")
		env[strings.TrimPrefix(k, "GATEWAY_")] = v
	}
	// The same reader and checks the gateway uses at start, fed only the preset's lines (defaults for the rest).
	want, err := fabricConfigFromEnv(func(k, d string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return d
	})
	if err == nil {
		err = want.validate()
	}
	if err != nil {
		problems = append(problems, err.Error())
		return problems, notes
	}
	have := g.Cfg.Fabric
	routing := want.EngineRouting
	if _, set := env["ENGINE_ROUTING"]; !set {
		routing = orOff(have.EngineRouting)
	}
	if len(p.Headers) > 0 && routing != "auto" {
		notes = append(notes, "the headers are ignored unless GATEWAY_ENGINE_ROUTING=auto")
	}
	if routing == "shadow" {
		notes = append(notes, "shadow routes like off and only records what auto would do")
	}
	diff := func(key, a, b string) {
		if _, set := env[key]; set && orOff(a) != orOff(b) {
			notes = append(notes, "GATEWAY_"+key+" differs from this gateway: restart with the preset's value to use it")
		}
	}
	diff("ENGINE_ROUTING", want.EngineRouting, have.EngineRouting)
	diff("AUTO_CLUSTERS", want.AutoClusters, have.AutoClusters)
	diff("FIT_ROUTING", want.FitRouting, have.FitRouting)
	return problems, notes
}

// orOff maps the zero value of a mode to "off".
func orOff(v string) string {
	if v == "" {
		return "off"
	}
	return v
}

// presetDigest is SHA-256 over the preset's canonical JSON (encoding/json sorts map keys).
func presetDigest(p routingPreset) string {
	raw, _ := json.Marshal(p)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// handleRoutingPresets serves the routes above. adminGuard already checked the admin key.
func (g *Gateway) handleRoutingPresets(w http.ResponseWriter, r *http.Request) *apiErr {
	s := g.routingPresets()
	if s == nil {
		return newErr(404, "routing profiles are off on this gateway", "not_found")
	}
	if s.loadErr != nil {
		// SECURITY: fail closed; never overwrite a file that could not be read.
		return newErr(503, "the routing profiles file could not be read; fix or move it and restart", "profiles_unavailable")
	}
	name := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, presetsRoute), "/")
	if name == "" {
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		s.mu.Lock()
		out := make([]Map, 0, len(s.items))
		for n, it := range s.items {
			out = append(out, Map{"name": n, "target": it.Preset.Target, "sha256": it.SHA256, "saved_at": it.SavedAt})
		}
		s.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
		send(w, 200, Map{"profiles": out, "max": presetMaxStored}, nil)
		return nil
	}
	if name != "check" && !presetNameRe.MatchString(name) {
		return newErr(404, "not found", "not_found") // SECURITY: allow-listed names only (CWE-22)
	}
	switch {
	case r.Method == http.MethodPost:
		// SECURITY: streaming cap (CWE-770); raw bytes so the closed-shape decoder sees the exact document.
		r.Body = http.MaxBytesReader(w, r.Body, presetMaxBody)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return newErr(413, "request too large", "too_large")
			}
			return newErr(400, "unreadable body", "invalid_request")
		}
		p, msg := decodePreset(body)
		if msg != "" {
			return newErr(400, msg, "invalid_profile")
		}
		problems, notes := g.checkPreset(p)
		if name == "check" {
			send(w, 200, Map{"valid": len(problems) == 0, "problems": problems, "notes": notes, "sha256": presetDigest(p)}, nil)
			return nil
		}
		if len(problems) > 0 {
			send(w, 400, Map{"error": Map{"code": "invalid_profile", "message": "the gateway would refuse this preset"},
				"problems": problems}, nil)
			return nil
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.items[name] == nil && len(s.items) >= presetMaxStored {
			return newErr(409, "too many stored routing profiles; delete one first", "profiles_full") // CWE-770
		}
		prev := s.items[name]
		it := &storedPreset{Preset: p, SHA256: presetDigest(p), SavedAt: time.Now().Unix()}
		s.items[name] = it
		if err := s.saveLocked(); err != nil {
			if prev == nil {
				delete(s.items, name)
			} else {
				s.items[name] = prev
			}
			return newErr(500, "could not save the routing profiles file", "save_failed")
		}
		send(w, 200, Map{"name": name, "sha256": it.SHA256, "saved_at": it.SavedAt, "notes": notes}, nil)
		return nil
	case r.Method == http.MethodGet && name != "check":
		s.mu.Lock()
		it := s.items[name]
		s.mu.Unlock()
		if it == nil {
			return newErr(404, "no such routing profile", "not_found")
		}
		problems, notes := g.checkPreset(it.Preset)
		send(w, 200, Map{"name": name, "preset": it.Preset, "sha256": it.SHA256, "saved_at": it.SavedAt,
			"valid": len(problems) == 0, "problems": problems, "notes": notes}, nil)
		return nil
	case r.Method == http.MethodDelete && name != "check":
		s.mu.Lock()
		defer s.mu.Unlock()
		prev := s.items[name]
		if prev == nil {
			return newErr(404, "no such routing profile", "not_found")
		}
		delete(s.items, name)
		if err := s.saveLocked(); err != nil {
			s.items[name] = prev
			return newErr(500, "could not save the routing profiles file", "save_failed")
		}
		send(w, 200, Map{"deleted": name}, nil)
		return nil
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}
