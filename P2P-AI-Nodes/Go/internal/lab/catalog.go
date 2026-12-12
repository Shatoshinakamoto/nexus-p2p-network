package lab

// catalog.go -- the offline lab's machine-readable tool catalogue (ADR-063; docs/files/pentest-tools-catalog.md).
//
// Purpose: describe every security tool the lab knows, in one data file, so the engine (and the model that
// triages its results) can pick tools strategically: by kind (SAST, SCA, secrets, binary, DAST, ...), by the
// target's languages (GitHub Linguist names), package ecosystems (OSV names), infrastructure files, network
// protocols (IANA service names) and the weaknesses each tool looks for (CWE and OWASP Top 10 2021 ids). The
// selector (select.go) uses it; `p2plab catalog` prints it.
//
// Inputs and trust boundaries: the catalogue is embedded into the p2plab binary at build time (go:embed), so it
// is exactly as trusted as the binary the runner attests; there is no runtime override in this version. It is
// still validated strictly at load (defence in depth against a bad edit in review): a catalogue that fails any
// check stops the lab run (fail closed, CWE-636).
//
// Security controls:
//   - No tool may need the network: `needs_network: true` is refused, and every target is either the workspace
//     or loopback (NIST SC-7; ADR-063 envelope). Network-facing tools are "dynamic" and loopback-only.
//   - Least functionality / human approval: dynamic, destructive and password-audit tools must declare a per-run
//     approval (NIST AC-6, CM-7; OWASP LLM06 excessive agency). The selector never runs a per-run tool without one.
//   - Fixed argv, no shell: argv is a list, placeholders are an allow-list ({target}, {report}, {semgrep_rules},
//     {trivy_cache}, {binary}, {files:<Language>}), executable names are bare names looked up on PATH (CWE-78,
//     CWE-88). The engine never builds a shell string.
//   - Strict JSON: unknown fields refused, size capped, every enum allow-listed, ids and names pattern-checked
//     (CWE-20, CWE-400).
// Dependencies: Go standard library only (encoding/json, embed, regexp).

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// CatalogSchema is the only schema version this engine reads.
const CatalogSchema = "p2p-lab-tools/v1"

// maxCatalogBytes bounds the embedded file (it is ~25 KB today).
const maxCatalogBytes = 1 << 20

//go:embed catalog/pentest-tools.catalog.json
var embeddedCatalog []byte

// CatalogEntry is one tool. Field meanings and vocabularies: docs/files/pentest-tools-catalog.md.
type CatalogEntry struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Bin          string   `json:"bin"`
	Kind         string   `json:"kind"`
	Phase        string   `json:"phase"`
	Shape        string   `json:"shape"`
	Universality string   `json:"universality"`
	Languages    []string `json:"languages"`
	Ecosystems   []string `json:"ecosystems"`
	IaC          []string `json:"iac"`
	Protocols    []string `json:"protocols"`
	Detects      []string `json:"detects"`
	Cost         string   `json:"cost"`
	Targets      string   `json:"targets"`
	NeedsNetwork bool     `json:"needs_network"`
	Approval     string   `json:"approval"`
	Destructive  bool     `json:"destructive"`
	Licence      string   `json:"licence"`
	Source       string   `json:"source"`
	Argv         []string `json:"argv"`
	Output       string   `json:"output"`
	Parser       string   `json:"parser"`
	Data         []string `json:"data"`
	// Requires lists other executables the tool needs on PATH (gosec needs go); bare names like Bin.
	Requires []string `json:"requires"`
	// Env names a fixed, engine-defined environment profile for the tool ("" or go-offline; external.go).
	Env      string   `json:"env"`
	Status   string   `json:"status"`
	UseCases []string `json:"use_cases"`
	Hints    string   `json:"hints"`
}

// Catalog is the whole file.
type Catalog struct {
	Schema  string         `json:"schema"`
	Updated string         `json:"updated"`
	Note    string         `json:"note"`
	Tools   []CatalogEntry `json:"tools"`
}

// Allow-lists. Adding a value here is a reviewed code change (docs/files/pentest-tools-catalog.md says who approves).
var (
	catKinds = set("sast", "sca", "secrets", "iac", "binary", "dast", "network", "crypto", "fingerprint", "fuzz",
		"password-audit", "reverse-eng", "host-audit")
	catPhases       = set("static", "binary", "dynamic")
	catShapes       = set("inspect", "search", "trace", "compare", "workflow", "observe")
	catUniversality = set("universal", "language", "ecosystem", "iac", "protocol", "binary", "capture")
	catCosts        = set("low", "medium", "high")
	catTargets      = set("workspace", "loopback")
	catApprovals    = set("none", "per-run")
	catOutputs      = set("stdout", "file")
	catStatuses     = set("builtin", "runnable", "planned")
	// catParsers are the output readers compiled into the engine (external.go). "none" = no parser yet.
	catParsers = set("builtin", "sarif", "bandit", "gosec", "trivy", "shellcheck", "checksec", "whatweb",
		"rea-exposure", "hadolint", "none")
	// catData are named offline data sets a tool needs; the engine maps each to a local path (select.go).
	catData       = set("semgrep-rules", "trivy-db", "osv-db", "yara-rules", "wordlists", "nuclei-templates")
	catEcosystems = set("Go", "PyPI", "npm", "crates.io", "Maven", "RubyGems", "NuGet", "Packagist")
	catIaC        = set("dockerfile", "compose", "kubernetes", "terraform")
	// catEnvs are the environment profiles compiled into external.go. A catalogue entry can only pick one by
	// name; it can never set an environment variable itself (CWE-454, CWE-15).
	catEnvs = set("", "go-offline", "node-offline")
	// catPlaceholders are the only {...} names argv may contain. {files:<Language>} is checked separately.
	// {url} is the loopback address of the lab's running target (the recorded-capture replica); dynamic tools only.
	catPlaceholders = set("target", "report", "semgrep_rules", "trivy_cache", "binary", "url")

	// builtinTools are the tools implemented inside p2plab: the line rules (scan.go) and, since B5 part 2, the
	// passive web checks over HAR recordings (webpassive.go).
	builtinTools = set("p2plab-rules", "p2plab-web")

	reCatID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)
	reCatBin      = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	reCatDetect   = regexp.MustCompile(`^(CWE-[0-9]{1,5}|OWASP-A(0[1-9]|10))$`)
	reCatProtocol = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,19}$`)
	reCatHole     = regexp.MustCompile(`\{[^{}]*\}`)
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// LoadCatalog parses and validates the embedded catalogue.
func LoadCatalog() (*Catalog, error) { return ParseCatalog(embeddedCatalog) }

// EmbeddedCatalogJSON returns the embedded catalogue bytes (for `p2plab catalog`).
func EmbeddedCatalogJSON() []byte { return append([]byte(nil), embeddedCatalog...) }

// ParseCatalog decodes b strictly and validates every entry.
//
// Security: size cap before decoding (CWE-400); DisallowUnknownFields and a single JSON value (CWE-20); every
// entry checked by validateEntry. Errors name the entry id and the rule, never echo large input.
func ParseCatalog(b []byte) (*Catalog, error) {
	if len(b) == 0 || len(b) > maxCatalogBytes {
		return nil, errors.New("catalog: empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Catalog
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("catalog: invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("catalog: trailing data after the JSON object")
	}
	if c.Schema != CatalogSchema {
		return nil, fmt.Errorf("catalog: schema %q not supported (want %s)", short(c.Schema), CatalogSchema)
	}
	if len(c.Tools) == 0 || len(c.Tools) > 500 {
		return nil, errors.New("catalog: needs 1-500 tools")
	}
	seen := map[string]bool{}
	builtin := 0
	for i := range c.Tools {
		e := &c.Tools[i]
		if err := validateEntry(e); err != nil {
			return nil, fmt.Errorf("catalog: tool %q: %w", short(e.ID), err)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("catalog: duplicate id %q", e.ID)
		}
		seen[e.ID] = true
		if e.Status == "builtin" {
			// SECURITY: a builtin is code compiled into the engine; the catalogue can only list the ones that
			// exist (builtinTools), never invent another (CWE-20).
			if !builtinTools[e.ID] {
				return nil, fmt.Errorf("catalog: %q is not a builtin of this engine", short(e.ID))
			}
			if e.ID == "p2plab-rules" {
				builtin++
			}
		}
	}
	if builtin != 1 {
		return nil, errors.New("catalog: the builtin line rules (p2plab-rules) are required")
	}
	return &c, nil
}

// validateEntry applies the per-tool rules listed in docs/files/pentest-tools-catalog.md.
func validateEntry(e *CatalogEntry) error {
	switch {
	case !reCatID.MatchString(e.ID):
		return errors.New("id must match " + reCatID.String())
	case e.Name == "" || len(e.Name) > 120:
		return errors.New("name must be 1-120 characters")
	case !catKinds[e.Kind]:
		return errors.New("unknown kind")
	case !catPhases[e.Phase]:
		return errors.New("unknown phase")
	case !catShapes[e.Shape]:
		return errors.New("unknown shape")
	case !catUniversality[e.Universality]:
		return errors.New("unknown universality")
	case !catCosts[e.Cost]:
		return errors.New("unknown cost")
	case !catTargets[e.Targets]:
		return errors.New("targets must be workspace or loopback")
	case !catApprovals[e.Approval]:
		return errors.New("unknown approval")
	case !catOutputs[e.Output]:
		return errors.New("unknown output")
	case !catStatuses[e.Status]:
		return errors.New("unknown status")
	case !catParsers[e.Parser]:
		return errors.New("unknown parser")
	case e.Licence == "" || len(e.Licence) > 80:
		return errors.New("licence is required")
	case e.Source == "" || len(e.Source) > 160:
		return errors.New("source is required")
	case len(e.Hints) > 600 || len(e.UseCases) > 10:
		return errors.New("hints or use_cases too long")
	case !catEnvs[e.Env]:
		return errors.New("unknown env profile")
	case len(e.Requires) > 4:
		return errors.New("requires lists at most 4 executables")
	}
	for _, r := range e.Requires {
		// SECURITY: a bare name resolved on the image's fixed PATH, never a path (CWE-426).
		if !reCatBin.MatchString(r) {
			return errors.New("requires entries must be bare executable names")
		}
	}
	if e.Env == "go-offline" && !contains(e.Requires, "go") {
		return errors.New("env go-offline needs requires [\"go\"]")
	}
	// SECURITY: the lab envelope. No tool may reach the network; dynamic tools touch loopback only (NIST SC-7).
	if e.NeedsNetwork {
		return errors.New("needs_network must be false: the lab has no network")
	}
	if (e.Phase == "dynamic") != (e.Targets == "loopback") {
		return errors.New("dynamic tools target loopback and only dynamic tools do")
	}
	// SECURITY: human approval for anything that runs against the live app, changes state or guesses passwords
	// (NIST AC-6; OWASP LLM06).
	if (e.Phase == "dynamic" || e.Destructive || e.Kind == "password-audit") && e.Approval != "per-run" {
		return errors.New("dynamic, destructive and password-audit tools need approval per-run")
	}
	// Status consistency: a runnable tool has an executable, argv and a parser; the builtin has none of them.
	switch e.Status {
	case "builtin":
		if e.Bin != "" || len(e.Argv) != 0 || e.Parser != "builtin" {
			return errors.New("the builtin tool has no bin or argv and parser builtin")
		}
	case "runnable":
		if !reCatBin.MatchString(e.Bin) || len(e.Argv) == 0 || e.Parser == "none" || e.Parser == "builtin" {
			return errors.New("a runnable tool needs bin, argv and a real parser")
		}
	case "planned":
		if e.Bin != "" && !reCatBin.MatchString(e.Bin) {
			return errors.New("bin must be a bare executable name")
		}
	}
	if e.Output == "file" && !argvHas(e.Argv, "{report}") {
		return errors.New("output file needs a {report} argument")
	}
	// SECURITY: only dynamic tools (loopback, per-run approval) may be pointed at the running target (NIST SC-7).
	if argvHas(e.Argv, "{url}") && e.Phase != "dynamic" {
		return errors.New("only dynamic tools may use {url}")
	}
	if err := validateArgv(e.Argv); err != nil {
		return err
	}
	return validateVocab(e)
}

// validateArgv allows only fixed strings with allow-listed placeholders (CWE-78, CWE-88).
func validateArgv(argv []string) error {
	if len(argv) > 40 {
		return errors.New("argv too long")
	}
	for _, a := range argv {
		if a == "" || len(a) > 256 || strings.ContainsAny(a, "\x00\n\r") {
			return errors.New("argv element empty, too long or with control characters")
		}
		for _, hole := range reCatHole.FindAllString(a, -1) {
			name := strings.Trim(hole, "{}")
			if lang, ok := strings.CutPrefix(name, "files:"); ok {
				// {files:<Language>} must be a whole argument: it expands to several argv elements.
				if a != hole || !knownLanguage(lang) {
					return errors.New("{files:<Language>} must be a whole argument with a known language")
				}
				continue
			}
			if !catPlaceholders[name] {
				return fmt.Errorf("unknown placeholder %q", short(hole))
			}
		}
		if strings.Count(a, "{") != strings.Count(a, "}") {
			return errors.New("unbalanced braces in argv")
		}
	}
	return nil
}

// validateVocab checks the matching fields against the shared vocabularies so an entry can actually match a
// profile (a typo would otherwise make a tool silently never run).
func validateVocab(e *CatalogEntry) error {
	for _, l := range e.Languages {
		if !knownLanguage(l) {
			return fmt.Errorf("unknown language %q (Linguist names, see profile.go)", short(l))
		}
	}
	for _, x := range e.Ecosystems {
		if !catEcosystems[x] {
			return fmt.Errorf("unknown ecosystem %q (OSV names)", short(x))
		}
	}
	for _, x := range e.IaC {
		if !catIaC[x] {
			return fmt.Errorf("unknown iac %q", short(x))
		}
	}
	for _, x := range e.Protocols {
		if !reCatProtocol.MatchString(x) {
			return fmt.Errorf("bad protocol %q (IANA service names)", short(x))
		}
	}
	for _, x := range e.Data {
		if !catData[x] {
			return fmt.Errorf("unknown data set %q", short(x))
		}
	}
	if len(e.Detects) == 0 {
		return errors.New("detects needs at least one CWE or OWASP id")
	}
	for _, x := range e.Detects {
		if !reCatDetect.MatchString(x) {
			return fmt.Errorf("bad detects id %q", short(x))
		}
	}
	// The universality says which list the selector matches on; that list must not be empty.
	need := map[string]int{"language": len(e.Languages), "ecosystem": len(e.Ecosystems), "iac": len(e.IaC),
		"protocol": len(e.Protocols)}
	if n, ok := need[e.Universality]; ok && n == 0 {
		return fmt.Errorf("universality %s needs a non-empty list", e.Universality)
	}
	if e.Universality == "binary" && e.Phase != "binary" {
		return errors.New("binary universality needs the binary phase")
	}
	return nil
}

func argvHas(argv []string, s string) bool {
	for _, a := range argv {
		if strings.Contains(a, s) {
			return true
		}
	}
	return false
}

// short bounds a string echoed in an error (CWE-209: no large or hostile input in messages).
func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}
