package gateway

// licence_facts.go — ADR-056 P1 on the existing licence registry (owner choice 2026-12-08, "Extend the existing
// registry"): reviewed model licence facts, the shared-network serving rule and licence receipts.
//
// How:
//   - Facts: GATEWAY_MODEL_LICENCES_FILE names a reviewed file (the repository ships deploy/model-licenses.json):
//       {"version": 1, "models": {"qwen2.5:3b": {"licence": "qwen-research", "source": "...", "verified": true}}}
//     A model's declared licence is the catalogue's `licence` first (operator, per digest), then this file, then a
//     trusted node attestation (licence_attest.go). Only entries with verified true are used unless
//     GATEWAY_MODEL_LICENCES_UNVERIFIED=on ("family rule" rows of the brainstorm table were not re-read).
//   - Serving rule (ADR-056 L0): with GATEWAY_LICENCE_SHARED_NETWORK=on (default) a model whose licence carries the
//     registry flag no-host (MNPL) is refused for every request, 403 licence_conflict, whatever the request accepts.
//     Set off only on a private gateway that serves its owner alone.
//   - Receipts (ADR-056 D59): with GATEWAY_LICENCE_RECEIPTS=on (default) an inference answer whose model licence is
//     known carries X-P2P-Model-License (SPDX) and X-P2P-License-Obligations (registry obligation flags).
//
// Inputs / trust boundaries: the facts file is operator input (checked like the model catalogue); model names come
// from the request (already validated); node claims never fill or widen a licence here (CWE-807).
//
// Security controls:
//   - Fail closed: a bad, oversized, group/other-writable or unknown-key file stops start-up; an entry whose licence
//     does not resolve in the registry stops start-up (CWE-20, CWE-636, CWE-732); unknown stays unknown (CWE-863).
//   - The catalogue always wins over the file, and the file over node attestations (CWE-807: a less trusted source
//     never overrides a more trusted one).
//   - Receipt headers hold only registry strings (SPDX ids, flag names), never node or request text (CWE-113).
//   - The serving rule is the gateway's; no request field can switch it off (NIST AC-3).
// Dependencies: internal/licence and the standard library only.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

const (
	maxLicenceFactsBytes  = 1 << 20
	maxLicenceFactsModels = 4096
	maxLicenceFactSource  = 512
)

// LicenceFacts is the GATEWAY_MODEL_LICENCES_* / GATEWAY_LICENCE_* configuration.
type LicenceFacts struct {
	File                            string            // GATEWAY_MODEL_LICENCES_FILE ("" = no file)
	Unverified                      bool              // GATEWAY_MODEL_LICENCES_UNVERIFIED (off|on)
	SharedNetwork                   bool              // GATEWAY_LICENCE_SHARED_NETWORK (on|off, default on)
	Receipts                        bool              // GATEWAY_LICENCE_RECEIPTS (on|off, default on)
	Models                          map[string]string // model -> declared licence, loaded by validLicenceFacts
	unverifiedW, sharedW, receiptsW string
}

func licenceFactsFromEnv(c *Config, g func(key, def string) string) {
	f := &c.LicenceFacts
	f.File = strings.TrimSpace(g("MODEL_LICENCES_FILE", ""))
	f.unverifiedW = strings.ToLower(strings.TrimSpace(g("MODEL_LICENCES_UNVERIFIED", "off")))
	f.sharedW = strings.ToLower(strings.TrimSpace(g("LICENCE_SHARED_NETWORK", "on")))
	f.receiptsW = strings.ToLower(strings.TrimSpace(g("LICENCE_RECEIPTS", "on")))
	f.Unverified, f.SharedNetwork, f.Receipts = f.unverifiedW == "on", f.sharedW != "off", f.receiptsW != "off"
}

// validLicenceFacts checks the words and loads the file. Anything wrong stops start-up.
func validLicenceFacts(c *Config) error {
	f := &c.LicenceFacts
	for name, w := range map[string]string{"GATEWAY_MODEL_LICENCES_UNVERIFIED": f.unverifiedW,
		"GATEWAY_LICENCE_SHARED_NETWORK": f.sharedW, "GATEWAY_LICENCE_RECEIPTS": f.receiptsW} {
		if w != "" && w != "on" && w != "off" {
			return errors.New(name + " must be on or off")
		}
	}
	if f.File == "" {
		return nil
	}
	m, err := loadLicenceFacts(f.File, f.Unverified)
	if err != nil {
		return fmt.Errorf("GATEWAY_MODEL_LICENCES_FILE: %v", err)
	}
	f.Models = m
	return nil
}

func loadLicenceFacts(path string, unverified bool) (map[string]string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the file")
	}
	defer fh.Close()
	st, err := fh.Stat() // SECURITY: checked on the open handle (CWE-367)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("must not be writable by group or others (chmod 644 or 600)")
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxLicenceFactsBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLicenceFactsBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxLicenceFactsBytes)
	}
	return parseLicenceFacts(b, unverified)
}

type licenceFact struct {
	Licence  string `json:"licence"`
	Source   string `json:"source"`
	Verified bool   `json:"verified"`
}

// parseLicenceFacts validates the document and returns model -> licence for the entries it may use.
func parseLicenceFacts(b []byte, unverified bool) (map[string]string, error) {
	var d struct {
		Comment string                 `json:"_comment"`
		Version int                    `json:"version"`
		Models  map[string]licenceFact `json:"models"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // SECURITY: a misspelt key must not silently drop a fact (CWE-20)
	if err := dec.Decode(&d); err != nil {
		return nil, errors.New("not a valid licence facts document")
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	if d.Version != 1 {
		return nil, errors.New("version must be 1")
	}
	if len(d.Models) > maxLicenceFactsModels {
		return nil, fmt.Errorf("more than %d models", maxLicenceFactsModels)
	}
	out := map[string]string{}
	for name, f := range d.Models {
		if !modelNameRe.MatchString(name) {
			return nil, errors.New("a model name is not valid")
		}
		if len(f.Source) > maxLicenceFactSource {
			return nil, errors.New("a source is too long")
		}
		// SECURITY: the same check as a catalogue declaration; a typo stops start-up (CWE-20).
		if reason, bad := validateCatalogueLicence(f.Licence); bad {
			return nil, fmt.Errorf("model %s: licence %s", name, reason)
		}
		if f.Verified || unverified {
			out[name] = f.Licence
		}
	}
	return out, nil
}

// declaredLicence is the model's licence declaration from the operator's sources, most trusted first: the catalogue
// entry, then the facts file. "" = none (the caller may still ask trusted attesters, licence_attest.go).
func (g *Gateway) declaredLicence(model string) string {
	if g.Reg != nil && g.Reg.catalog != nil {
		if m, ok := g.Reg.catalog.Lookup(model); ok && m.Licence != "" {
			return m.Licence
		}
	}
	if f := g.Cfg.LicenceFacts.Models[model]; f != "" {
		return f
	}
	return g.ollamaShowLicence(model)
}

// licenceServingReason applies ADR-056 L0 to a request without a licence constraint: "" = the model may be served.
func (g *Gateway) licenceServingReason(model string) string {
	if !g.Cfg.LicenceFacts.SharedNetwork {
		return ""
	}
	return licence.ServingReason(g.declaredLicence(model), true)
}

// setLicenceReceipt adds the receipt headers for model when receipts are on and its licence is known.
func (g *Gateway) setLicenceReceipt(h http.Header, model string) {
	if !g.Cfg.LicenceFacts.Receipts {
		return
	}
	r, ok := licence.ReceiptOf(g.declaredLicence(model))
	if !ok {
		return
	}
	h.Set("X-P2P-Model-License", r.SPDX)
	if len(r.Obligations) > 0 {
		h.Set("X-P2P-License-Obligations", strings.Join(r.Obligations, ","))
	}
}
