package registry

// catalog.go -- (moved from package gateway by ADR-051 R-3 step 4, 2026-12-12; the load/validate/lookup half of
// models_catalog.go, no behaviour change; the provisioner stays in package gateway) the operator's model allow-list: model identity by SHA-256 digest, and
// safe, signed provisioning of allow-listed models onto attached nodes (MASTER-TODO section 6,
// NEXT_TODO section 4).
//
// Purpose: a model tag ("llama3.2:1b") is only a display name. Anyone who controls a node, or a
// registry, can put different weights behind the same tag. With GATEWAY_MODEL_CATALOG_FILE the
// operator pins each model the gateway may serve to one content digest, and names the registry
// hosts models may come from. Then:
//   - routing serves a catalog model only from nodes that prove they hold exactly that digest
//     (attached nodes report digests of loaded models; the local Ollama reports them in
//     /api/tags); a node with a different digest under the same tag is excluded;
//   - a model that is not in the catalog is refused (404 model_not_found);
//   - with GATEWAY_MODEL_AUTO_PROVISION=true, a request for a catalog model marked
//     "auto_provision" that no node holds makes the gateway send one approved attached node a
//     signed NODE-SPEC load_model{model:{name,digest}} command. The node pulls only if its own
//     operator allows it (allow_pull, allowed_models) and refuses the result unless the pulled
//     content has exactly that digest (ADR-005). The client gets 503 model_provisioning with
//     Retry-After and retries.
//
// Catalog file (JSON, see docs/files/model-catalog.md):
//
//	{"version": 1,
//	 "allowed_sources": ["registry.ollama.ai", "hf.co"],
//	 "models": [{"name": "llama3.2:1b", "digest": "sha256:<64 hex>", "vram_gb": 1.6, "auto_provision": true}]}
//
// Inputs / trust boundaries: the catalog file is operator configuration (trusted once its
// integrity checks pass); node digest reports are untrusted and only compared with it; command
// results from nodes are untrusted (only a bounded error code is kept).
//
// Security controls:
//   - CWE-494 (download of code without integrity check) / ADR-005: identity is the digest;
//     nodes verify it after pulling, and the gateway routes only to nodes that report it.
//   - CWE-345: tag-swap defence, a node serving other content under a catalog tag gets no work.
//   - CWE-829 / CWE-918: models may come only from allow-listed registry hosts (default
//     registry.ollama.ai only); no URL, port, IP literal or credentials can be named.
//   - CWE-732 / CWE-367: the file must not be writable by group or others, checked on the open
//     handle; at most 1 MiB and 1024 models; unknown fields and bad entries stop start-up
//     (fail closed, CWE-636).
//   - CWE-770 / NIST SC-5: at most one provisioning per node and maxProvisioning in total; a
//     node that refuses a model is not asked again for provisionBackoff.
//   - CWE-345 / NIST SC-13: load_model goes out in the existing Ed25519-signed, 60 s envelopes.
//   - NIST AU-2: every provisioning request and outcome is logged (validated names only).
//
// Dependencies: Go standard library and internal/licence (a leaf package) only; Map is a local alias.
import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

// Map is the loose JSON object type used by admin views (same shape as gateway.Map).
type Map = map[string]any

// ModelKey is the catalog and scheduler key of a model name: the implicit ":latest" tag is dropped.
func ModelKey(name string) string { return strings.TrimSuffix(name, ":latest") }

const (
	// MaxCatalogFileBytes and MaxCatalogModels bound the catalog (CWE-770).
	MaxCatalogFileBytes = 1 << 20
	MaxCatalogModels    = 1024
	maxCatalogSources   = 32
	// defaultModelSource is Ollama's registry: a name without a host comes from it.
	defaultModelSource = "registry.ollama.ai"
)

var (
	// catalogNameRe is an Ollama model reference: [host/][namespace/]model[:tag]. Lower-case
	// path segments as Ollama requires; no scheme, port, credentials, ".." or spaces (CWE-20).
	catalogNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}(/[a-z0-9][a-z0-9._-]{0,99}){0,2}(:[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$`)
	// sourceHostRe is a DNS host name with at least one dot (CWE-20, CWE-918).
	sourceHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// CatalogDigestRe is a sha256 digest, with or without Ollama's "sha256:" prefix.
	CatalogDigestRe = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

// CatalogModel is one allow-listed model.
type CatalogModel struct {
	Name          string  `json:"name"`
	Digest        string  `json:"digest"`
	VRAMGB        float64 `json:"vram_gb,omitempty"`
	AutoProvision bool    `json:"auto_provision,omitempty"`
	// Licence is the model's declared licence id or SPDX expression (for example "apache-2.0"
	// or "Apache-2.0 OR MIT"). It is operator-declared catalogue metadata, not a node-supplied
	// claim; a node never sets it. Empty means undeclared -> the licence gate treats it as
	// "unknown" (routed only when the requirement allows unknown; page 12 §3.2). SECURITY: the
	// value is validated against the internal/licence registry at load so a typo cannot silently
	// widen or mis-state the policy (CWE-20), and it is never taken from the model's own
	// /api/show response (that field is not trusted for routing, page 12 §3.5).
	Licence string `json:"licence,omitempty"`
	// Source is the registry host the name refers to (derived, not read from the file).
	Source string `json:"-"`

	// Manifest is the per-loadable-unit licence manifest (D31, page 12 §2.5):
	// every loadable unit the run uses besides the base model artefact —
	// adapter, dataset/index shards, merged components, pool members. Empty
	// means "model only" and preserves the pre-D31 behaviour. A composite's
	// manifest is bound to the content digest, so a node or operator cannot
	// swap parts without changing the digest. It is untrusted metadata
	// (CWE-20) and is validated at load then resolved against the registry
	// like any declaration.
	Manifest []licence.ManifestUnit `json:"manifest,omitempty"`
	// UMD is the optional universal model descriptor block (Auto recommendation, models_umd.go).
	// It holds only what a recommender needs to rank and size a model: parameter counts, KV
	// shape, a quality index, operator speed priors and a suggested slot count. These are
	// operator declarations of prior numbers, never measurements a node can forge to widen
	// trust (brainstorm 02 §3/§8). An absent block leaves every entry's behaviour exactly as
	// before: the recommender uses neutral priors for that entry.
	UMD *ModelUMD `json:"umd,omitempty"`
	// Derived, populated by LoadModelCatalog (not in the on-disk file; json:"-").
	detectedLicence licence.Detection
}

// CatalogFile is the on-disk format.
type CatalogFile struct {
	Version        int            `json:"version"`
	AllowedSources []string       `json:"allowed_sources"`
	Models         []CatalogModel `json:"models"`
}

// ModelCatalog is the loaded, validated allow-list. Read-only after load.
type ModelCatalog struct {
	byKey   map[string]CatalogModel // ModelKey(name) -> entry
	sources []string
}

// ModelSource returns the registry host a model reference points at.
func ModelSource(name string) string {
	first, rest, found := strings.Cut(name, "/")
	if found && strings.Contains(first, ".") && rest != "" {
		return first
	}
	return defaultModelSource
}

// NormDigest strips the "sha256:" prefix; digests are compared as 64 lower-case hex.
func NormDigest(d string) string { return strings.TrimPrefix(strings.ToLower(d), "sha256:") }

// LoadModelCatalog reads and validates the catalog file. An empty path means no catalog (nil,
// nil). Any problem is an error, so the gateway refuses to start (fail closed, CWE-636).
func LoadModelCatalog(path string) (*ModelCatalog, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// SECURITY: an allow-list others can change is no allow-list (CWE-732); checked on the open
	// handle, so the file checked is the file read (CWE-367). Windows: protect it with an ACL.
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must not be writable by group or others (chmod 644 or 600)", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxCatalogFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxCatalogFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, MaxCatalogFileBytes)
	}
	return ParseModelCatalog(b)
}

// ParseModelCatalog validates a catalog document (see LoadModelCatalog).
func ParseModelCatalog(b []byte) (*ModelCatalog, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // SECURITY: a misspelt key must not silently drop a control (CWE-20)
	var d CatalogFile
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("model catalog is not valid: %v", err)
	}
	if dec.More() {
		return nil, errors.New("model catalog has trailing data")
	}
	if d.Version != 1 {
		return nil, errors.New("model catalog version must be 1")
	}
	if len(d.AllowedSources) == 0 {
		d.AllowedSources = []string{defaultModelSource} // deny by default: only Ollama's registry
	}
	if len(d.AllowedSources) > maxCatalogSources {
		return nil, fmt.Errorf("model catalog allows more than %d sources", maxCatalogSources)
	}
	allowed := map[string]bool{}
	for _, s := range d.AllowedSources {
		if !sourceHostRe.MatchString(s) || len(s) > 253 {
			return nil, fmt.Errorf("model catalog source %q is not a host name", s)
		}
		allowed[s] = true
	}
	if len(d.Models) == 0 || len(d.Models) > MaxCatalogModels {
		return nil, fmt.Errorf("model catalog must list 1 to %d models", MaxCatalogModels)
	}
	c := &ModelCatalog{byKey: map[string]CatalogModel{}}
	for s := range allowed {
		c.sources = append(c.sources, s)
	}
	sort.Strings(c.sources)
	for i, m := range d.Models {
		if !catalogNameRe.MatchString(m.Name) || strings.Contains(m.Name, "..") {
			return nil, fmt.Errorf("model catalog entry %d: invalid name", i)
		}
		if !CatalogDigestRe.MatchString(m.Digest) {
			return nil, fmt.Errorf("model catalog entry %d (%s): digest must be sha256 hex", i, m.Name)
		}
		if math.IsNaN(m.VRAMGB) || m.VRAMGB < 0 || m.VRAMGB > 4096 {
			return nil, fmt.Errorf("model catalog entry %d (%s): vram_gb must be 0..4096", i, m.Name)
		}
		if m.Licence != "" {
			// A declared licence must resolve in the registry (id or SPDX or a valid OR/AND
			// expression of known ids). An unrecognised value is refused at load so a typo cannot
			// turn into "unknown" by accident or, worse, be treated as permissive (CWE-20).
			if reason, bad := ValidateCatalogueLicence(m.Licence); bad {
				return nil, fmt.Errorf("model catalog entry %d (%s): licence %q %s", i, m.Name, m.Licence, reason)
			}
		}
		// SECURITY (CWE-770/CWE-20): validate a D31 runtime manifest at load so a
		// malformed catalogue fails closed instead of dropping units at routing time.
		// SECURITY (CWE-770): 256 is the catalogue-level unit bound; the licence evaluator
		// itself stops at 128 (maxLicenceEntries). Keep both fail closed, the looser
		// catalogue bound tolerates per-unit declared-length headroom (max 512) for the
		// 128 units the evaluator actually inspects.
		if len(m.Manifest) > 256 {
			return nil, fmt.Errorf("model catalog entry %d (%s): manifest has %d units, max 256", i, m.Name, len(m.Manifest))
		}
		for j, u := range m.Manifest {
			if u.ID == "" {
				return nil, fmt.Errorf("model catalog entry %d (%s) manifest unit %d: empty id", i, m.Name, j)
			}
			if len(u.Declared) > 512 {
				return nil, fmt.Errorf("model catalog entry %d (%s) manifest unit %d: declaration exceeds 512 bytes", i, m.Name, j)
			}
			if u.Scope != "" && u.Scope != "model" && u.Scope != "adapter" && u.Scope != "dataset" &&
				u.Scope != "index" && u.Scope != "merged-component" && u.Scope != "pool-member" {
				return nil, fmt.Errorf("model catalog entry %d (%s) manifest unit %d: unknown scope %q", i, m.Name, j, u.Scope)
			}
			if u.Source != "" && u.Source != "nexus-component" && u.Source != "weight-metadata" &&
				u.Source != "umd" && u.Source != "none" {
				return nil, fmt.Errorf("model catalog entry %d (%s) manifest unit %d: unknown source %q", i, m.Name, j, u.Source)
			}
		}
		// SECURITY (CWE-20/CWE-770): validate the optional UMD block at load, same as every
		// other numeric field: bounded, finite, and an ActiveB > ParamsB contradiction is an
		// error so a malformed descriptor stops start-up rather than skewing Auto picks.
		if err := ValidateUMD(m.UMD); err != nil {
			return nil, fmt.Errorf("model catalog entry %d (%s): %w", i, m.Name, err)
		}
		m.Source = ModelSource(m.Name)
		// SECURITY: only allow-listed registries (CWE-829, CWE-918).
		if !allowed[m.Source] {
			return nil, fmt.Errorf("model catalog entry %d (%s): source %s is not in allowed_sources", i, m.Name, m.Source)
		}
		// Detection provenance for this entry (page 12 §6): the same operator-declared
		// licence string that was just validated, resolved with the fail-closed resolver
		// so the exposed "licence_detection" record cannot disagree with the gate's own
		// acceptance. A catalogue entry with no licence resolves to unknown/none, which
		// is the fail-closed answer (CWE-20).
		m.detectedLicence = catalogueDetectionResolver(m)
		m.Digest = NormDigest(m.Digest)
		k := ModelKey(m.Name)
		if _, dup := c.byKey[k]; dup {
			return nil, fmt.Errorf("model catalog lists %s twice", m.Name)
		}
		c.byKey[k] = m
	}
	return c, nil
}

// Lookup returns the catalog entry for a model name. A nil catalog allows nothing explicitly
// (callers check for nil first: no catalog means the catalog rules are off).
func (c *ModelCatalog) Lookup(name string) (CatalogModel, bool) {
	if c == nil {
		return CatalogModel{}, false
	}
	m, ok := c.byKey[ModelKey(name)]
	return m, ok
}

// PinnedDigest is the hook other gateway code (for example the admin pull route) uses before
// signing a load_model: it returns the digest the catalog pins for name. ok is false when a
// catalog is set and does not list name (the caller must refuse). With no catalog it returns
// ("", true): nothing is pinned.
func (c *ModelCatalog) PinnedDigest(name string) (string, bool) {
	if c == nil {
		return "", true
	}
	m, ok := c.Lookup(name)
	return m.Digest, ok
}

// ValidateCatalogueLicence checks a catalogue declaration (id, SPDX string or an OR/AND
// expression of them). It returns "" when valid or an error phrase otherwise. It is used at load
// so a malformed declaration stops the gateway rather than being read as "unknown" (CWE-20).
func ValidateCatalogueLicence(s string) (string, bool) {
	e := licence.ParseExpression(s)
	if e.Unknown || len(e.Licences) == 0 {
		return "is not a known licence id or SPDX expression", true
	}
	for _, id := range e.Licences {
		if !licence.IsKnownId(id) && licence.SPDXOf(id) == "" {
			return "names unknown id " + id, true
		}
	}
	return "", false
}

// catalogueDetectionResolver computes the detection provenance for a catalogue entry's
// declared licence (page 12 §6 "Detection"). It returns the same fail-closed answer
// the gate will use at load time: an empty declaration is unknown with SourceNone
// (CWE-20); a declared id/expression is recorded with the weight-metadata source and
// the whole expression kept as evidence.
//
// SECURITY: this is a pure function of the already-validated operator declaration; it
// never guesses a licence and never reads node-supplied /api/show text. Routing still
// uses m.Licence (the expression) so the detection record cannot diverge from the
// licence decision.
func catalogueDetectionResolver(m CatalogModel) licence.Detection {
	if strings.TrimSpace(m.Licence) == "" {
		return licence.DetectOne(m.Name, licence.SourceNone, "")
	}
	return licence.DetectOne(m.Name, licence.SourceWeightMetadata, m.Licence)
}

// List returns the entries sorted by name (admin view).
func (c *ModelCatalog) List() []Map {
	if c == nil {
		return []Map{}
	}
	out := make([]Map, 0, len(c.byKey))
	for _, m := range c.byKey {
		e := Map{"name": m.Name, "digest": "sha256:" + m.Digest, "source": m.Source, "auto_provision": m.AutoProvision}
		if m.Licence != "" {
			e["licence"] = m.Licence
		}
		// Additive (same spirit as licence_detection above): the UMD block, when present, is
		// shown on the admin view so an operator can audit exactly which priors a pick used.
		if m.UMD != nil {
			e["umd"] = m.UMD
		}
		// Additive detection record (page 12 §6, NIST AU-12): the operator can see which
		// source the entry's declared licence came from and what evidence backs it. This is
		// new data alongside the existing "licence" key, not a change to the routing gate,
		// so a caller that ignores it behaves exactly as today (additive, no-op path).
		e["licence_detection"] = m.detectedLicence
		if m.VRAMGB > 0 {
			e["vram_gb"] = m.VRAMGB
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out
}

// VRAMGB is the operator's size for name, or 0 when the catalog does not give one.
func (c *ModelCatalog) VRAMGB(name string) float64 {
	m, _ := c.Lookup(name)
	return m.VRAMGB
}

// nodeDigestLocked is the digest n proves for model: an attached node's report of a loaded
// Entries returns every catalog entry (unordered copy). It replaces direct access to the unexported map from package
// gateway (ADR-051 R-3: no cross-package field access). A nil catalog has none.
func (c *ModelCatalog) Entries() []CatalogModel {
	if c == nil {
		return nil
	}
	out := make([]CatalogModel, 0, len(c.byKey))
	for _, m := range c.byKey {
		out = append(out, m)
	}
	return out
}

// Sources returns a copy of the allowed registry hosts, sorted.
func (c *ModelCatalog) Sources() []string {
	if c == nil {
		return nil
	}
	return append([]string(nil), c.sources...)
}
