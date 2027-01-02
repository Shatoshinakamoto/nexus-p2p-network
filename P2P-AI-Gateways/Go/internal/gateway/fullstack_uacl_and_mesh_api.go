// fullstack_uacl_and_mesh_api.go: Live HTTP API & atomic disk persistence for:
//   - GET/POST /v1/admin/uacl/policy         (Operator UACL Master Gateway granular + fine-grained opt-in)
//   - GET      /v1/p2p/diagnostics/public    (Zero-central-server decentralized opt-in diagnostics/benchmarks/debug feed)
//   - GET/POST /v1/admin/mesh/discovery      (5-tier failsafe + 8-transport polyglot zero-port-forward chain & bandwidth peer ranking)
//
// Security controls:
//   - NIST AC-3 / AC-6 / CWE-285: /v1/admin/uacl/policy and /v1/admin/mesh/discovery require full Role == "admin"
//     (scoped observe/propose keys cannot alter or read UACL operator consent).
//   - Deny-by-default privacy (CWE-200 / CWE-285): /v1/p2p/diagnostics/public returns 404 when no
//     `diagnostics_*_public` UACL scope is granted; when opted in, it emits only the exact granted
//     scopes and fine-grained `service:metric` fields, with regex secret redaction on debug lines.
//   - CWE-22 / CWE-367: optional UACL policy persistence path refuses `..` traversal and writes via
//     sibling temp file + fsync + atomic rename.
//   - CWE-400 / CWE-770: request bodies are capped at 64 KiB via g.readBodyLimit.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/loopguard"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

const uaclMaxBodyBytes = 64 << 10

var uaclSecretRedactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`sk-[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._-]{12,}`),
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

func redactDiagnosticLine(s string) string {
	out := s
	for _, pat := range uaclSecretRedactPatterns {
		out = pat.ReplaceAllString(out, "[REDACTED]")
	}
	return out
}

type persistedUACLFile struct {
	SubjectID   string              `json:"subject_id"`
	Granted     []string            `json:"granted"`
	FineGrained map[string][]string `json:"fine_grained"`
	Warnings    []string            `json:"warnings"`
	UpdatedUnix int64               `json:"updated_unix"`
}

// confinePersistPath ensures a client-supplied policy path resolves inside the
// gateway's state directory (the directory of stateFile). If no state file is
// configured, the gateway's current working directory is used as the base.
// SECURITY (CWE-22): blocks `/etc/...`, `C:\...` and `..` escapes from the
// admin policy endpoint.
func confinePersistPath(stateFile, candidate string) error {
	_, _, err := persistPathWithin(stateFile, candidate)
	return err
}

// persistPathWithin returns the absolute state directory and the candidate's path relative to it.
// Parameters are those of confinePersistPath. It fails when the candidate is outside that directory (CWE-22).
func persistPathWithin(stateFile, candidate string) (absBase, rel string, err error) {
	base := filepath.Dir(stateFile)
	if strings.TrimSpace(stateFile) == "" {
		if cwd, err := os.Getwd(); err == nil {
			base = cwd
		} else {
			base = "."
		}
	}
	absBase, err = filepath.Abs(base)
	if err != nil {
		return "", "", errors.New("cannot resolve policy base directory")
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", "", errors.New("cannot resolve persist_file path")
	}
	rel, err = filepath.Rel(absBase, absCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", errors.New("persist_file must stay within the gateway state directory (CWE-22)")
	}
	return absBase, rel, nil
}

// errNotAPolicyFile is the fixed answer for a target that holds, or will hold, something else (no path in it, CWE-209).
var errNotAPolicyFile = errors.New("persist_file names a file that is not a UACL policy file; choose another name")

// checkPersistTarget refuses a policy path that would replace another file of the gateway.
//
// The state directory also holds the gateway's own files (keys and usage, node approvals, projects, missions), and
// many of them end in .json. Naming one of them by mistake would replace it with a policy.
// Parameters: stateFile is Config.StateFile (may be empty); candidate is the path from the request, already confined
// by confinePersistPath. Returns nil when the file does not exist yet or holds a policy written by SaveUACLPolicyAtomic.
// SECURITY (CWE-73, CWE-732; NIST SI-10): decides by what the file holds, not by a list of names, so a file that a
// later version adds is covered too. The state file is refused by name as well, because it does not exist before the
// first save. Anything that cannot be read or checked is refused (fail closed, CWE-636).
func checkPersistTarget(stateFile, candidate string) error {
	if strings.TrimSpace(stateFile) != "" {
		a, errA := filepath.Abs(stateFile)
		b, errB := filepath.Abs(candidate)
		// EqualFold: on Windows and macOS another spelling is the same file.
		if errA != nil || errB != nil || strings.EqualFold(a, b) {
			return errNotAPolicyFile
		}
	}
	absBase, rel, err := persistPathWithin(stateFile, candidate)
	if err != nil {
		return errNotAPolicyFile
	}
	// SECURITY (CWE-22, CWE-59): os.Root keeps every step inside the state directory, so a folder in the path that is a
	// link to another place cannot lead the check out of it.
	root, err := os.OpenRoot(absBase)
	if errors.Is(err, os.ErrNotExist) {
		return nil // nothing there yet that could be replaced
	}
	if err != nil {
		return errNotAPolicyFile
	}
	defer root.Close()
	// SECURITY (CWE-59): Lstat, so a link is seen as a link and refused, whatever it points to.
	st, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxUACLPolicyFileBytes {
		return errNotAPolicyFile
	}
	raw, err := root.ReadFile(rel)
	if err != nil {
		return errNotAPolicyFile
	}
	// Every policy file has these five fields and no others; Marshal writes them even when they are empty.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 {
		return errNotAPolicyFile
	}
	for _, name := range []string{"subject_id", "granted", "fine_grained", "warnings", "updated_unix"} {
		if _, ok := fields[name]; !ok {
			return errNotAPolicyFile
		}
	}
	return nil
}

// maxUACLPolicyFileBytes caps a policy file that is read back (CWE-400).
const maxUACLPolicyFileBytes = 1 << 20

// SaveUACLPolicyAtomic persists a UACLPolicy to disk atomically (temp + sync + rename, CWE-367).
func SaveUACLPolicyAtomic(path string, pol *UACLPolicy) error {
	clean := filepath.Clean(path)
	// SECURITY (CWE-22): reject any '..' segment and require a .json target.
	// A client-supplied path is additionally confined to the gateway's state
	// directory by the HTTP handler before it ever reaches here.
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if seg == ".." {
			return errors.New("refused UACL policy path containing '..' (CWE-22)")
		}
	}
	if !strings.HasSuffix(clean, ".json") {
		return errors.New("UACL policy path must end in .json")
	}
	granted := make([]string, 0, len(pol.Granted))
	for s, on := range pol.Granted {
		if on {
			granted = append(granted, string(s))
		}
	}
	sort.Strings(granted)

	fg := make(map[string][]string, len(pol.FineGrained))
	for s, rules := range pol.FineGrained {
		list := make([]string, 0, len(rules))
		for rule, on := range rules {
			if on {
				list = append(list, rule)
			}
		}
		sort.Strings(list)
		if len(list) > 0 {
			fg[string(s)] = list
		}
	}

	doc := persistedUACLFile{
		SubjectID:   pol.SubjectID,
		Granted:     granted,
		FineGrained: fg,
		Warnings:    append([]string(nil), pol.Warnings...),
		UpdatedUnix: time.Now().Unix(),
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".uacl-policy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := replacefile.Rename(tmpName, clean); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// LoadUACLPolicyFromFile loads and validates a persisted UACLPolicy JSON file (capped at 1 MiB, CWE-400).
func LoadUACLPolicyFromFile(path string) (*UACLPolicy, error) {
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if seg == ".." {
			return nil, errors.New("refused UACL policy path containing '..' (CWE-22)")
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxUACLPolicyFileBytes {
		return nil, errors.New("UACL policy file exceeds 1 MiB cap (CWE-400)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc persistedUACLFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	subj := doc.SubjectID
	if subj == "" {
		subj = "gateway-local"
	}
	pol := NewUACLPolicy(subj)
	for _, s := range doc.Granted {
		if err := pol.Grant(UACLScope(s)); err != nil {
			return nil, err
		}
	}
	for s, rules := range doc.FineGrained {
		for _, rule := range rules {
			parts := strings.SplitN(rule, ":", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return nil, errors.New("invalid fine-grained UACL rule format")
			}
			if err := pol.GrantResource(UACLScope(s), parts[0], parts[1]); err != nil {
				return nil, err
			}
		}
	}
	pol.Warnings = append(pol.Warnings, doc.Warnings...)
	return pol, nil
}

type uaclMeshState struct {
	mu              sync.RWMutex
	policy          *UACLPolicy
	policyFile      string
	mutual          MutualDiscoveryPolicy
	debugRing       []string
	transportProbes []loopguard.TransportProbe
}

func (g *Gateway) getUACLMeshState() *uaclMeshState {
	g.uaclMeshOnce.Do(func() {
		subj := g.Cfg.GatewayID
		if subj == "" {
			subj = "nexus-p2p-gateway"
		}
		pfile := strings.TrimSpace(os.Getenv("GATEWAY_UACL_POLICY_FILE"))
		var pol *UACLPolicy
		if pfile != "" {
			if loaded, err := LoadUACLPolicyFromFile(pfile); err == nil {
				pol = loaded
			}
		}
		if pol == nil {
			pol = NewUACLPolicy(subj)
		}
		g.uaclMesh = &uaclMeshState{
			policy:     pol,
			policyFile: pfile,
			mutual: MutualDiscoveryPolicy{
				AllowDecentralizedDiscovery: true,
				AllowCentralizedDiscovery:   false,
				CentralAdvertisesToMesh:     false,
				MeshDiscoversCentral:        false,
			},
			debugRing: []string{
				"gateway startup complete; uacl deny-by-default active",
			},
			transportProbes: []loopguard.TransportProbe{
				{Name: string(TransportLanMdnsDevMesh), Priority: 1, Healthy: true, LatencyMs: 1.0},
				{Name: string(TransportNexusQuicStun), Priority: 2, Healthy: true, LatencyMs: 15.0},
				{Name: string(TransportWebRtcIceStun), Priority: 3, Healthy: true, LatencyMs: 22.0},
				{Name: string(TransportLibp2pAutoNatDcutr), Priority: 4, Healthy: true, LatencyMs: 30.0},
				{Name: string(TransportIrohDerpMagic), Priority: 5, Healthy: true, LatencyMs: 35.0},
				{Name: string(TransportCentralOptInDir), Priority: 8, Healthy: false, LastError: "central opt-in off"},
			},
		}
	})
	return g.uaclMesh
}

func serializeUACLPolicy(pol *UACLPolicy) Map {
	granted := make([]string, 0, len(pol.Granted))
	for s, on := range pol.Granted {
		if on {
			granted = append(granted, string(s))
		}
	}
	sort.Strings(granted)

	fg := Map{}
	for s, rules := range pol.FineGrained {
		list := make([]string, 0, len(rules))
		for rule, on := range rules {
			if on {
				list = append(list, rule)
			}
		}
		sort.Strings(list)
		if len(list) > 0 {
			fg[string(s)] = list
		}
	}
	allCatalog := make([]string, 0, len(allUaclScopes))
	for _, s := range allUaclScopes {
		allCatalog = append(allCatalog, string(s))
	}
	return Map{
		"subject_id":     pol.SubjectID,
		"granted_scopes": granted,
		// Only these switch something in this gateway; the other scopes are recorded and shown, and nothing reads them.
		"enforced_scopes":  []string{string(UaclDiagnosticsBenchmarksPublic), string(UaclDiagnosticsDebugRedacted), string(UaclDiagnosticsTelemetryPublic)},
		"fine_grained":     fg,
		"warnings":         pol.Warnings,
		"available_scopes": allCatalog,
	}
}

func (g *Gateway) uaclAndMeshRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	switch r.URL.Path {
	case "/v1/admin/uacl/policy":
		k, e := g.auth(ip, r, true)
		if e != nil {
			return true, e
		}
		if k.Role != "admin" {
			return true, newErr(403, "full admin key required for UACL policy changes", "forbidden")
		}
		st := g.getUACLMeshState()
		if r.Method == http.MethodGet {
			st.mu.RLock()
			resp := serializeUACLPolicy(st.policy)
			st.mu.RUnlock()
			return true, ok(w, resp)
		}
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		body, be := g.readBodyLimit(w, r, uaclMaxBodyBytes)
		if be != nil {
			return true, be
		}
		st.mu.Lock()
		defer st.mu.Unlock()

		subj := st.policy.SubjectID
		var next *UACLPolicy
		if optAll, _ := body["opt_in_all"].(bool); optAll {
			next = OptInAllWithWarning(subj)
		} else {
			if reset, _ := body["reset"].(bool); reset {
				next = NewUACLPolicy(subj)
			} else {
				// Clone existing policy before applying updates so errors leave state untouched.
				next = NewUACLPolicy(subj)
				for s, on := range st.policy.Granted {
					if on {
						_ = next.Grant(s)
					}
				}
				for s, rules := range st.policy.FineGrained {
					for rule, on := range rules {
						if on {
							parts := strings.SplitN(rule, ":", 2)
							if len(parts) == 2 {
								_ = next.GrantResource(s, parts[0], parts[1])
							}
						}
					}
				}
			}
			if rawScopes, okCast := body["grant_scopes"].([]any); okCast {
				for _, item := range rawScopes {
					s, isStr := item.(string)
					if !isStr || len(s) > 96 {
						return true, newErr(400, "invalid UACL scope string", "invalid_request")
					}
					if err := next.Grant(UACLScope(s)); err != nil {
						return true, newErr(400, "unknown UACL scope", "invalid_request")
					}
				}
			}
			if rawRevoke, okCast := body["revoke_scopes"].([]any); okCast {
				for _, item := range rawRevoke {
					if s, isStr := item.(string); isStr {
						delete(next.Granted, UACLScope(s))
						delete(next.FineGrained, UACLScope(s))
					}
				}
			}
			if rawFG, okCast := body["fine_grained"].(map[string]any); okCast {
				for scopeName, rulesAny := range rawFG {
					ruleList, okList := rulesAny.([]any)
					if !okList {
						return true, newErr(400, "fine_grained values must be arrays of service:metric strings", "invalid_request")
					}
					for _, rItem := range ruleList {
						ruleStr, isStr := rItem.(string)
						parts := strings.SplitN(ruleStr, ":", 2)
						if !isStr || len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(ruleStr) > 128 {
							return true, newErr(400, "invalid fine_grained service:metric rule", "invalid_request")
						}
						if err := next.GrantResource(UACLScope(scopeName), parts[0], parts[1]); err != nil {
							return true, newErr(400, "unknown UACL scope in fine_grained", "invalid_request")
						}
					}
				}
			}
		}

		if pfile, okPath := body["persist_file"].(string); okPath && strings.TrimSpace(pfile) != "" {
			// SECURITY (CWE-22): a persist path from the request body must stay
			// inside the gateway's state directory, so an authenticated admin
			// cannot pivot this endpoint into writing files anywhere on disk.
			if err := confinePersistPath(g.Cfg.StateFile, pfile); err != nil {
				return true, newErr(400, err.Error(), "invalid_request")
			}
			// SECURITY (CWE-73): and it must not replace another file of the gateway.
			if err := checkPersistTarget(g.Cfg.StateFile, pfile); err != nil {
				return true, newErr(400, err.Error(), "invalid_request")
			}
			if err := SaveUACLPolicyAtomic(pfile, next); err != nil {
				return true, newErr(400, "cannot persist UACL policy file", "invalid_request")
			}
			st.policyFile = pfile
		} else if st.policyFile != "" {
			if err := SaveUACLPolicyAtomic(st.policyFile, next); err != nil {
				return true, newErr(500, "failed updating UACL policy file", "internal")
			}
		}
		st.policy = next
		return true, ok(w, serializeUACLPolicy(st.policy))

	case "/v1/p2p/diagnostics/public":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		st := g.getUACLMeshState()
		st.mu.RLock()
		pol := st.policy
		hasTelem := pol.IsAllowed(UaclDiagnosticsTelemetryPublic)
		hasBench := pol.IsAllowed(UaclDiagnosticsBenchmarksPublic)
		hasDebug := pol.IsAllowed(UaclDiagnosticsDebugRedacted)
		if !hasTelem && !hasBench && !hasDebug {
			st.mu.RUnlock()
			// Deny by default: reveal nothing when diagnostics sharing is not opted in (CWE-200).
			return true, newErr(404, "decentralized diagnostics opt-in is off", "not_found")
		}

		const svc = "nexus-p2p-network"
		activeScopes := []string{}
		fgOut := Map{}
		collectFG := func(sc UACLScope) {
			if rules := pol.FineGrained[sc]; len(rules) > 0 {
				arr := make([]string, 0, len(rules))
				for k, on := range rules {
					if on {
						arr = append(arr, k)
					}
				}
				sort.Strings(arr)
				fgOut[string(sc)] = arr
			}
		}

		nodesOnline, nodesTotal := g.Reg.NodeCounts()
		uptimeSec := int64(time.Since(g.started).Seconds())

		out := Map{
			"peer_id":            pol.SubjectID,
			"service":            svc,
			"opt_in_diagnostics": true,
		}

		canonicalFiltered := Map{}
		if hasTelem {
			activeScopes = append(activeScopes, string(UaclDiagnosticsTelemetryPublic))
			collectFG(UaclDiagnosticsTelemetryPublic)
			rawTelem := map[string]any{
				"nodes_online": nodesOnline,
				"nodes_total":  nodesTotal,
				"uptime_sec":   uptimeSec,
			}
			telemFiltered := Map{}
			for k, v := range rawTelem {
				if pol.IsResourceAllowed(UaclDiagnosticsTelemetryPublic, svc, k) {
					telemFiltered[k] = v
				}
			}
			out["telemetry"] = telemFiltered
			canonicalFiltered["telemetry"] = telemFiltered
		}
		if hasBench {
			activeScopes = append(activeScopes, string(UaclDiagnosticsBenchmarksPublic))
			collectFG(UaclDiagnosticsBenchmarksPublic)
			// SECURITY: publish THIS node's real, measured bandwidth spec, never a
			// hard-coded fantasy peer (the former 800 GB/s "sample" was fabricated
			// and published as if measured). The spec is measured at most once per
			// process and cached, so a flood of diagnostics GETs cannot trigger
			// repeated benchmarking (CWE-400). Every figure carries a measured/absent
			// flag so a peer can tell a measurement from an unknown (CWE-1390).
			ms := localMeasuredPeerSpec(pol.SubjectID)
			rawBench := map[string]any{
				// Predicted decode speed from the MEASURED spec (RAM-served hot tier
				// on this GPU-less gateway); honest, not a fixed advertised number.
				"predicted_colibri_moe_tok_per_sec": predictFromMeasured(ms, 12.0, 0.75, 0.05),
				"avg_stage_sec":                     g.avgStageS,
				// Provenance so the feed is self-describing and auditable.
				"measured_ram_gb":        ms.Spec.RamGB,
				"measured_ram_bw_gbs":    ms.Spec.RamBwGBs,
				"ram_size_measured":      ms.RAMSizeMeasured,
				"ram_bandwidth_measured": ms.RAMBwMeasured,
				"vram_present":           ms.VRAMPresent,
				"nvme_measured":          ms.NVMeMeasured,
				"measurement_basis":      ms.Basis,
				"measured_at_unix":       ms.MeasuredAtUnix,
			}
			benchFiltered := Map{}
			for k, v := range rawBench {
				if pol.IsResourceAllowed(UaclDiagnosticsBenchmarksPublic, svc, k) {
					benchFiltered[k] = v
				}
			}
			out["benchmarks"] = benchFiltered
			canonicalFiltered["benchmarks"] = benchFiltered
		}
		if hasDebug {
			activeScopes = append(activeScopes, string(UaclDiagnosticsDebugRedacted))
			collectFG(UaclDiagnosticsDebugRedacted)
			redacted := make([]string, 0, len(st.debugRing))
			for _, line := range st.debugRing {
				redacted = append(redacted, redactDiagnosticLine(line))
			}
			out["debug_logs"] = redacted
			canonicalFiltered["debug_logs"] = redacted
		}
		sort.Strings(activeScopes)
		out["uacl_scopes"] = activeScopes
		out["uacl_fine_grained"] = fgOut
		st.mu.RUnlock()

		canonBytes, _ := json.Marshal(canonicalFiltered)
		sum := sha256.Sum256(canonBytes)
		out["bundle_sha256"] = hex.EncodeToString(sum[:])
		return true, ok(w, out)

	case "/v1/admin/mesh/discovery":
		k, e := g.auth(ip, r, true)
		if e != nil {
			return true, e
		}
		if k.Role != "admin" {
			return true, newErr(403, "full admin key required", "forbidden")
		}
		st := g.getUACLMeshState()
		if r.Method == http.MethodPost {
			body, be := g.readBodyLimit(w, r, uaclMaxBodyBytes)
			if be != nil {
				return true, be
			}
			st.mu.Lock()
			if v, okB := body["allow_decentralized"].(bool); okB {
				st.mutual.AllowDecentralizedDiscovery = v
			}
			if v, okB := body["allow_centralized"].(bool); okB {
				st.mutual.AllowCentralizedDiscovery = v
			}
			if v, okB := body["central_advertises_to_mesh"].(bool); okB {
				st.mutual.CentralAdvertisesToMesh = v
			}
			if v, okB := body["mesh_discovers_central"].(bool); okB {
				st.mutual.MeshDiscoversCentral = v
			}
			if rawProbes, okP := body["transport_probes"]; okP {
				b, err := json.Marshal(rawProbes)
				if err == nil {
					var parsed []loopguard.TransportProbe
					if err := json.Unmarshal(b, &parsed); err == nil && len(parsed) <= 32 {
						st.transportProbes = parsed
					}
				}
			}
			st.mu.Unlock()
		} else if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}

		st.mu.RLock()
		mut := st.mutual
		probes := append([]loopguard.TransportProbe(nil), st.transportProbes...)
		st.mu.RUnlock()

		availTiers := map[DiscoveryTier]bool{
			TierDecentralizedDHT:      true,
			TierLanMdns:               true,
			TierPublicStun:            true,
			TierMeshDiscoveredCentral: true,
			TierStaticCentralFallback: true,
		}
		failsafeChain := ResolveFailsafeDiscoveryChain(mut, availTiers)

		availTransports := map[PolyglotTransport]bool{
			TransportLanMdnsDevMesh:     true,
			TransportNexusQuicStun:      true,
			TransportWebRtcIceStun:      true,
			TransportLibp2pAutoNatDcutr: true,
			TransportIrohDerpMagic:      true,
			TransportMainlineDhtTorrent: true,
			TransportNostrRelaySignal:   true,
			TransportCentralOptInDir:    true,
		}
		allowCentral := mut.AllowCentralizedDiscovery && mut.CentralAdvertisesToMesh && mut.MeshDiscoversCentral
		zeroPortChain := SelectZeroPortForwardChain(availTransports, allowCentral)

		return true, ok(w, Map{
			"mutual_policy":            mut,
			"failsafe_discovery_tiers": failsafeChain,
			"zero_port_forward_chain":  zeroPortChain,
			"transport_ladder":         loopguard.SummarizeTransportLadder(probes),
			// A worked example of the order, from a fixed list: nothing was probed, and no connection of this gateway uses
			// the stored choice. Said in the answer, so nobody takes it for a live state or a switch.
			"informational": true,
		})
	}
	return false, nil
}
