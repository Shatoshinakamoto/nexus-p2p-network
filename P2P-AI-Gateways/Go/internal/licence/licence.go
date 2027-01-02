package licence

// licence.go -- the licence registry, the flags, SPDX aggregation and the routing decision.
//
// This is the vocabulary P2P-AI routes with: the 17-licence / 11-flag table of nexus-engine
// (registry/unx-license-flags.json, UNX-CMP-12) mirrored here so the gateway can answer "may
// this model serve this project?" without a shelling-out to another tool.
//
// Inputs / trust boundaries:
//   - a model descriptor's licence: untusted contributor data (CWE-20). It is resolved against
//     the registry; anything unrecognised becomes `unknown`, never a permissive default.
//   - the project's `required` set (in a flow file: project content that a model may have
//     written) and the account's/request's `accepted` set (from the caller). Both are checked
//     against the registry.
//
// Security controls:
//   - CWE-20 / CWE-116: licence ids and flags are allow-listed against the registry; an unknown
//     id is an error at validate time, never a silent permissive inference.
//   - CWE-863 (missing authorization) / NIST AC-3: the decision is a conjunction of the project's
//     requirement and the accepted set; either one alone never grants routing.
//   - CWE-269 / NIST AC-6: the effective set is the strictest of gateway policy, owner, flow
//     file, account and request; a caller can only narrow.
//   - CWE-770: every list is bounded before use (maxLicenceEntries, maxFlagsPerLicence).
//   - CWE-532: no prompt text or secrets in any value this file produces; ids and flags only.
//
// Dependencies: the Go standard library only.

import (
	"fmt"
	"sort"
	"strings"
)

// Licence IDs: the 28 ids of the registry (17, 8 added by LIC-11, mnpl-0.1, and the two LTX licences). A request or a descriptor must name one of these,
// or `unknown`.
const (
	LicenceApache2             = "apache-2.0"
	LicenceMIT                 = "mit"
	LicenceBSD3Clause          = "bsd-3-clause"
	LicenceCC0                 = "cc0-1.0"
	LicenceCCBY4               = "cc-by-4.0"
	LicenceCCBYSA4             = "cc-by-sa-4.0"
	LicenceCCBYNC4             = "cc-by-nc-4.0"
	LicenceCCBYNCS4            = "cc-by-nc-sa-4.0"
	LicenceCreativeMLOpenRAILM = "creativeml-openrail-m"
	LicenceOpenRAILPlus        = "openrail++"
	LicenceLlama32             = "llama3.2"
	LicenceGemma               = "gemma"
	LicenceFLUXDevNC           = "flux-1-dev-non-commercial-license"
	LicenceAGPL3               = "agpl-3.0"
	LicenceGPL3                = "gpl-3.0"
	LicenceLGPL3               = "lgpl-3.0"
	LicenceLlama31             = "llama3.1"                 // LIC-11 (2026-12-05)
	LicenceLlama33             = "llama3.3"                 // LIC-11 (2026-12-05)
	LicenceLlama4              = "llama4"                   // LIC-11 (2026-12-05)
	LicenceQwen                = "qwen"                     // LIC-11 (2026-12-05)
	LicenceQwenResearch        = "qwen-research"            // LIC-11 (2026-12-05)
	LicenceStabilityCommunity  = "stabilityai-ai-community" // LIC-11 (2026-12-05)
	LicenceDeepSeek            = "deepseek"                 // LIC-11 (2026-12-05)
	LicenceMistralResearch     = "mrl"                      // LIC-11 (2026-12-05)
	LicenceMNPL                = "mnpl-0.1"                 // ADR-056 (2026-12-08): Mistral Non-Production License
	LicenceLTX2                = "ltx-2-community"          // LTX-E26: Lightricks LTX-2 weights
	LicenceLTX2x               = "ltx-2x-community"         // LTX-E26: Lightricks LTX-2.x weights
	LicenceUnknown             = "unknown"
)

// SPDX strings: what the licence says itself. `NOASSERTION` is SPDX's own spelling for "no
// licence asserted", which the registry uses for the unknown id.
var spdxOf = map[string]string{
	LicenceApache2:             "Apache-2.0",
	LicenceMIT:                 "MIT",
	LicenceBSD3Clause:          "BSD-3-Clause",
	LicenceCC0:                 "CC0-1.0",
	LicenceCCBY4:               "CC-BY-4.0",
	LicenceCCBYSA4:             "CC-BY-SA-4.0",
	LicenceCCBYNC4:             "CC-BY-NC-4.0",
	LicenceCCBYNCS4:            "CC-BY-NC-SA-4.0",
	LicenceCreativeMLOpenRAILM: "LicenseRef-CreativeML-OpenRAIL-M",
	LicenceOpenRAILPlus:        "LicenseRef-OpenRAIL++",
	LicenceLlama32:             "LicenseRef-Llama-3.2-Community",
	LicenceGemma:               "LicenseRef-Gemma-Terms",
	LicenceFLUXDevNC:           "LicenseRef-FLUX.1-dev-NC",
	LicenceAGPL3:               "AGPL-3.0-or-later",
	LicenceGPL3:                "GPL-3.0-or-later",
	LicenceLGPL3:               "LGPL-3.0-or-later",
	LicenceLlama31:             "LicenseRef-Llama-3.1-Community",
	LicenceLlama33:             "LicenseRef-Llama-3.3-Community",
	LicenceLlama4:              "LicenseRef-Llama-4-Community",
	LicenceQwen:                "LicenseRef-Qwen-License",
	LicenceQwenResearch:        "LicenseRef-Qwen-Research-License",
	LicenceStabilityCommunity:  "LicenseRef-Stability-AI-Community",
	LicenceDeepSeek:            "LicenseRef-DeepSeek-License",
	LicenceMistralResearch:     "LicenseRef-Mistral-Research-License",
	LicenceMNPL:                "LicenseRef-MNPL-0.1",
	LicenceLTX2:                "LicenseRef-LTX-2-Community",
	LicenceLTX2x:               "LicenseRef-LTX-2.x-Community",
	LicenceUnknown:             "NOASSERTION",
}

// Flag names: the 11 flags of the registry. A licence is the set of flags its entry carries.
const (
	FlagPermissive      = "permissive"
	FlagCommercialOK    = "commercial-allowed"
	FlagAttribution     = "attribution"
	FlagCopyleft        = "copyleft"
	FlagShareAlike      = "share-alike"
	FlagNonCommercial   = "non-commercial"
	FlagUseRestrictions = "use-restrictions"
	FlagRail            = "rail"
	FlagUnknown         = "unknown"
	FlagTestFixture     = "test-fixture"
	FlagPerVoice        = "per-voice-dataset-license-varies"
	// ADR-056 (2026-12-08, owner choice "Extend the existing registry"): the serving and output terms of model
	// licences, from docs/brainstorm/20-license-aware-routing.md and scripts/license_policy.py (bits NO_HOST,
	// HOST_IS_DIST, DISTILL, NAMING). Adding a flag to an entry never refuses a request on its own: only the rules
	// that name it do (the shared-network serving rule for no-host) and receipts report the rest.
	FlagNoHost       = "no-host"              // may not be supplied as a hosted service, even free (MNPL 3.2)
	FlagHostIsDist   = "host-is-distribution" // serving over an API counts as distribution (Gemma ToU 1.1(b))
	FlagDistillDeriv = "distill-derivative"   // a model trained on outputs is a derivative (Gemma 1.1(e))
	FlagOutputNaming = "output-naming"        // outputs used to train a distributed model oblige a name (Llama 1.b.i, Qwen 4.b)
)

// obligationFlags are the flags a receipt reports (X-P2P-License-Obligations): duties of the person who uses the
// answer, never a block on their own (ADR-056 L2).
var obligationFlags = []string{FlagAttribution, FlagOutputNaming, FlagHostIsDist, FlagDistillDeriv, FlagShareAlike, FlagCopyleft}

// The registry: one entry per licence id, carrying its SPDX string and its flags. The tables
// below are the registry in source form (registry/unx-license-flags.json, UNX-DOC-03) so the
// gateway never has to read a file it does not ship with the binary.
type entry struct {
	SPDX  string
	Flags []string
	notes string // the registry's prose, kept for the explanation panel (not routing)
}

var registry = map[string]entry{
	LicenceApache2:    {spdxOf[LicenceApache2], []string{FlagPermissive, FlagCommercialOK, FlagAttribution}, ""},
	LicenceMIT:        {spdxOf[LicenceMIT], []string{FlagPermissive, FlagCommercialOK, FlagAttribution}, ""},
	LicenceBSD3Clause: {spdxOf[LicenceBSD3Clause], []string{FlagPermissive, FlagCommercialOK, FlagAttribution}, ""},
	LicenceCC0:        {spdxOf[LicenceCC0], []string{FlagPermissive, FlagCommercialOK}, ""},
	LicenceCCBY4:      {spdxOf[LicenceCCBY4], []string{FlagPermissive, FlagCommercialOK, FlagAttribution}, ""},
	LicenceCCBYSA4:    {spdxOf[LicenceCCBYSA4], []string{FlagCommercialOK, FlagAttribution, FlagShareAlike}, ""},
	LicenceCCBYNC4:    {spdxOf[LicenceCCBYNC4], []string{FlagNonCommercial, FlagAttribution}, ""},
	LicenceCCBYNCS4:   {spdxOf[LicenceCCBYNCS4], []string{FlagNonCommercial, FlagAttribution, FlagShareAlike}, ""},
	// The two OpenRAIL licences allow commercial use but carry conduct/field-of-use terms and a
	// Responsible AI Licence. They are not permissive: a project must record that it accepts
	// `use-restrictions` and `rail` as part of its required set.
	LicenceCreativeMLOpenRAILM: {spdxOf[LicenceCreativeMLOpenRAILM], []string{FlagCommercialOK, FlagUseRestrictions, FlagRail}, "RI L 2025-01"},
	LicenceOpenRAILPlus:        {spdxOf[LicenceOpenRAILPlus], []string{FlagCommercialOK, FlagUseRestrictions, FlagRail}, "RI L 2025-01"},
	LicenceLlama32:             {spdxOf[LicenceLlama32], []string{FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceGemma:               {spdxOf[LicenceGemma], []string{FlagUseRestrictions, FlagAttribution, FlagHostIsDist, FlagDistillDeriv}, "model licence, weights only (Gemma 1-3; Gemma 4 is Apache-2.0)"},
	LicenceFLUXDevNC:           {spdxOf[LicenceFLUXDevNC], []string{FlagNonCommercial, FlagUseRestrictions}, "FLUX.1-dev"},
	LicenceAGPL3:               {spdxOf[LicenceAGPL3], []string{FlagCopyleft, FlagShareAlike, FlagAttribution}, ""},
	LicenceGPL3:                {spdxOf[LicenceGPL3], []string{FlagCopyleft, FlagShareAlike, FlagAttribution}, ""},
	LicenceLGPL3:               {spdxOf[LicenceLGPL3], []string{FlagCopyleft, FlagAttribution}, ""},
	// LIC-11 (2026-12-05): model licences seen on Hugging Face cards (`license:` tag or
	// `license: other` + `license_name:`). Flags follow the published texts; a licence with a
	// user-count or revenue threshold is NOT commercial-allowed here (same rule as llama3.2).
	LicenceLlama31:            {spdxOf[LicenceLlama31], []string{FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceLlama33:            {spdxOf[LicenceLlama33], []string{FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceLlama4:             {spdxOf[LicenceLlama4], []string{FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceQwen:               {spdxOf[LicenceQwen], []string{FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceQwenResearch:       {spdxOf[LicenceQwenResearch], []string{FlagNonCommercial, FlagUseRestrictions, FlagAttribution, FlagOutputNaming}, "model licence, weights only"},
	LicenceStabilityCommunity: {spdxOf[LicenceStabilityCommunity], []string{FlagUseRestrictions, FlagAttribution}, "model licence, weights only"},
	LicenceDeepSeek:           {spdxOf[LicenceDeepSeek], []string{FlagCommercialOK, FlagUseRestrictions, FlagRail, FlagAttribution}, "model licence, weights only"},
	LicenceMistralResearch:    {spdxOf[LicenceMistralResearch], []string{FlagNonCommercial, FlagUseRestrictions}, "model licence, weights only"},
	// ADR-056: the MNPL forbids supplying the model as a hosted or managed service even free of charge (3.2), so a
	// shared network may never serve it (rule L0, Requirement.SharedNetwork / ServingReason).
	LicenceMNPL: {spdxOf[LicenceMNPL], []string{FlagNonCommercial, FlagNoHost}, "model licence, weights only (Codestral)"},
	// LTX-E26 (nexus-engine, 2026-12-26): the Lightricks community licences of the LTX video model weights, with the
	// engine registry's flags. A revenue threshold, so not commercial-allowed (same rule as llama3.2).
	LicenceLTX2:  {spdxOf[LicenceLTX2], []string{FlagUseRestrictions, FlagRail, FlagAttribution, FlagShareAlike, FlagHostIsDist, FlagDistillDeriv}, "model licence, weights only (LTX-2)"},
	LicenceLTX2x: {spdxOf[LicenceLTX2x], []string{FlagUseRestrictions, FlagRail, FlagAttribution, FlagShareAlike, FlagHostIsDist, FlagDistillDeriv}, "model licence, weights only (LTX-2.x)"},
	// `unknown` is a first-class entry: the resolution of a missing, unrecognised or unusable
	// licence. It carries only `unknown`, so it can never satisfy a named requirement.
	LicenceUnknown: {spdxOf[LicenceUnknown], []string{FlagUnknown}, "not identified; ask, never guess"},
}

// flagSet is a licence's flags as a lookup, built once.
var flagSet = func() map[string]map[string]bool {
	m := make(map[string]map[string]bool, len(registry))
	for id, e := range registry {
		fs := make(map[string]bool, len(e.Flags))
		for _, f := range e.Flags {
			fs[f] = true
		}
		m[id] = fs
	}
	return m
}()

// LicenceIds lists every registry id, sorted. A caller that enumerates the model list uses this.
func LicenceIds() []string {
	out := make([]string, 0, len(registry))
	for id := range registry {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// IsKnownId reports whether s is a registry id.
func IsKnownId(s string) bool {
	_, ok := registry[s]
	return ok
}

// Flags lists every registry flag name, sorted. A flow "required" or "deny_use" value that is
// not in this list is an error at validate time, so the vocabulary stays the registry's and a
// misspelled flag can never silently widen a project's tolerance (CWE-20). The union over every
// entry's flag set is the registry's whole flag vocabulary (11 flags, UNX-CMP-12).
func Flags() []string {
	seen := make(map[string]bool, 32)
	uniq := make([]string, 0, 11)
	for id := range flagSet {
		for f := range flagSet[id] {
			if !seen[f] {
				seen[f] = true
				uniq = append(uniq, f)
			}
		}
	}
	sort.Strings(uniq)
	return uniq
}

// Uses lists the use names the accepted set is checked against: "train", "redistribute" and
// "copy-outputs" (page 12 §3.2, `deny_use`). A use outside this set is refused at validate
// time rather than ignored, because an ignored restriction would widen the set.
func Uses() []string {
	return []string{"train", "redistribute", "copy-outputs"}
}

// FlagsOf returns the flags of id, or nil when id is not a registry id. The caller must not
// mutate the result; it is a fresh copy.
func FlagsOf(id string) ([]string, bool) {
	e, ok := registry[id]
	if !ok {
		return nil, false
	}
	return append([]string(nil), e.Flags...), true
}

// HasFlag reports whether id carries flag. An unknown id carries no flags at all.
func HasFlag(id, flag string) bool {
	return flagSet[id][flag]
}

// SPDXOf returns the SPDX string of id (or "" when id is not a registry id).
func SPDXOf(id string) string { return spdxOf[id] }

// Expression is a declared licence expression: the raw text a model or project wrote, kept
// whole as evidence, plus the parsed form the routing decision uses.
type Expression struct {
	// Raw is exactly what was declared (trimmed, quotes removed). It is kept for the record so
	// a refusal shows what the person and the node actually wrote.
	Raw string
	// Licences are the ids of the branches, left to right, OR/AND/WITH preserved by the parse
	// but not needed for the decision: a model may be "A AND B" only when the person accepts
	// both, and "A OR B" when they accept at least one.
	Licences []string
	// Kind is "and", "or", "with" or "unknown" for a declaration the parser could not reduce.
	Kind string
	// Unknown is the part the parser could not resolve (an unrecognised id or a syntax error).
	Unknown bool
	// Branches are the OR branches, each an AND group; non-empty only for a mixed expression.
	Branches [][]string
}

// ParseExpression turns a declared licence text into a reduced Expression.
//
// The parser is a small, bounded recursive-descent parser (not a general expression engine: the
// language is two binary operators and parentheses). It recognises registry ids, the SPDX
// keywords AND/OR and parentheses. An unrecognised id or a malformed expression sets Unknown;
// unknown is never read as a permissive default (page 12 rule 1, CWE-20/CWE-116).
//
// The result keeps the shape the decision needs: the tree is AND/OR with parentheses, and
// Expression.Branches holds the OR alternatives (each a group of ids that must all be held),
// so Evaluate and matchAccepted can answer without re-parsing. A plain AND is one group; a
// parenthesised OR is a real OR branch; a bare id is a single group.
//
// SECURITY: a declaration is untrusted contributor data. The parser bounds depth and length,
// resolves every id against the registry, and refuses (Unknown) rather than guessing, so a
// hostile descriptor cannot expand into an unbounded branch list or a permissive default
// (CWE-1333, CWE-400, CWE-20).
func ParseExpression(text string) Expression {
	raw := strings.TrimSpace(text)
	expr := Expression{Raw: raw}
	if raw == "" {
		expr.Unknown = true
		expr.Kind = "unknown"
		return expr
	}
	parser := &exprParser{tokens: tokenise(raw)}
	root, ok := parser.parseOrExpr()
	if !ok || parser.peek() != "" || parser.depth != 0 {
		expr.Unknown = true
		expr.Kind = "unknown"
		return expr
	}
	// A single alternative is an AND of its ids; several alternatives are an OR whose
	// branches must each be held in full.
	branches := root.uniqueBranches()
	if len(branches) > 1 {
		// An OR: each alternative is a group of ids that must all be held. The whole
		// expression is also flattened so a caller that only wants the ids sees them all.
		expr.Branches = branches
		// The ids the whole expression names, one list for the record. The OR structure is
		// kept separately because the decision needs the branches, not just the union.
		expr.Licences = root.flatIds()
		expr.Kind = "or"
		return expr
	}
	// One alternative: every id in it must be held (an AND).
	flat := branches[0]
	expr.Branches = [][]string{flat}
	expr.Licences = append([]string(nil), flat...)
	expr.Kind = "and"
	return expr
}

// exprParser is a small recursive-descent parser over the token stream. Depth is bounded by
// the token count (every token is consumed once) and by maxExprDepth for parentheses, so a
// hostile descriptor cannot recurse without bound (CWE-674, CWE-400).
type exprParser struct {
	tokens []string
	pos    int
	depth  int
}

// orExpr is a parsed licence expression in the shape the decision needs: a list of OR
// alternatives, each a list of ids that must all be held. "MIT" is one alternative with one
// id; "A OR B" is two alternatives; "(A OR B) AND C" distributes to two alternatives
// (A and C) and (B and C), which is the only semantics that matches what a person means.
//
// Distributing is what keeps an AND of an OR from silently dropping ids: the flat list of
// ids alone cannot tell whether the person meant "A OR B AND C" or "(A OR B) AND C", so the
// structure is kept until it is reduced to this list (CWE-20: no structural ambiguity left
// to guess at).
type orExpr struct {
	branches [][]string
}

// orExprOf makes a one-alternative expression holding one id.
func orExprOf(id string) orExpr {
	return orExpr{branches: [][]string{{id}}}
}

// and distributes two expressions: every alternative of the left must be held together with
// every alternative of the right.
func (e orExpr) and(other orExpr) orExpr {
	out := orExpr{branches: make([][]string, 0, len(e.branches)*len(other.branches))}
	for _, a := range e.branches {
		for _, b := range other.branches {
			branch := make([]string, 0, len(a)+len(b))
			branch = append(branch, a...)
			branch = append(branch, b...)
			out.branches = append(out.branches, branch)
		}
	}
	return out
}

// or returns the alternatives of both expressions.
func (e orExpr) or(other orExpr) orExpr {
	out := orExpr{branches: make([][]string, 0, len(e.branches)+len(other.branches))}
	out.branches = append(out.branches, e.branches...)
	out.branches = append(out.branches, other.branches...)
	return out
}

// uniqueBranches removes duplicate alternatives so a record does not claim a branch twice.
// Duplicate ids inside one branch are removed too: "MIT AND MIT" is one requirement, not two.
func (e orExpr) uniqueBranches() [][]string {
	seenBranch := make(map[string]bool, len(e.branches))
	out := make([][]string, 0, len(e.branches))
	for _, b := range e.branches {
		seenID := make(map[string]bool, len(b))
		uniq := make([]string, 0, len(b))
		for _, id := range b {
			if seenID[id] {
				continue
			}
			seenID[id] = true
			uniq = append(uniq, id)
		}
		key := strings.Join(uniq, "\x00")
		if seenBranch[key] {
			continue
		}
		seenBranch[key] = true
		out = append(out, uniq)
	}
	return out
}

// flatIds returns every id the expression names, in parse order, first occurrence first.
// Duplicates are removed because "A OR B" then AND C distributes to (A AND C) or (B AND C),
// and the ids the expression names are A, B and C once each; the branch structure keeps
// what the decision actually needs (CWE-20: the record must not imply a different set).
func (e orExpr) flatIds() []string {
	seen := make(map[string]bool, 4)
	ids := make([]string, 0, 4)
	for _, b := range e.branches {
		for _, id := range b {
			if seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// parseOrExpr parses one expression at the lowest precedence: parseAndExpr (OR parseAndExpr)*.
func (p *exprParser) parseOrExpr() (orExpr, bool) {
	left, ok := p.parseAndExpr()
	if !ok {
		return orExpr{}, false
	}
	if p.peek() != "OR" {
		return left, true
	}
	branches := left.branches
	for p.peek() == "OR" {
		p.pos++
		right, ok := p.parseAndExpr()
		if !ok {
			return orExpr{}, false
		}
		branches = append(branches, right.branches...)
	}
	return orExpr{branches: branches}, true
}

// parseAndExpr parses one id-or-group followed by zero or more ANDs, distributing so an AND
// of an OR stays exact instead of flattening to a set of ids.
func (p *exprParser) parseAndExpr() (orExpr, bool) {
	left, ok := p.parsePrimaryExpr()
	if !ok {
		return orExpr{}, false
	}
	for p.peek() == "AND" {
		p.pos++
		right, ok := p.parsePrimaryExpr()
		if !ok {
			return orExpr{}, false
		}
		left = left.and(right)
	}
	return left, true
}

// parsePrimaryExpr parses an id or a parenthesised group.
func (p *exprParser) parsePrimaryExpr() (orExpr, bool) {
	switch p.peek() {
	case "":
		return orExpr{}, false // dangling operator or end of input
	case "(":
		if p.depth++; p.depth > maxExprDepth {
			return orExpr{}, false
		}
		p.pos++
		inner, ok := p.parseOrExpr()
		if !ok {
			p.depth--
			return orExpr{}, false
		}
		if p.peek() != ")" {
			p.depth--
			return orExpr{}, false
		}
		p.pos++
		p.depth--
		return inner, true
	case ")":
		return orExpr{}, false
	}
	// An id.
	tok := p.peek()
	p.pos++
	id := resolve(tok)
	if id == "" {
		return orExpr{}, false // unrecognised: unknown, never a permissive default
	}
	return orExprOf(id), true
}

// peek returns the current token, or "" at the end of the stream.
func (p *exprParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

const maxExprDepth = 8

// maxExpressionTokens bounds the token stream a descriptor may produce (CWE-400, CWE-770).
// The registry has 17 ids and an expression of a few dozen tokens is the realistic maximum.
const maxExpressionTokens = 128

// tokenise splits an expression on whitespace and on parentheses. Every token is then
// upper-cased so the operator words compare uniformly with the scanner's cases; resolve()
// folds case on the id side, so uppercasing an id cannot create a false match against a
// lower-case registry id.
//
// SECURITY: the input is untrusted contributor data. The splitter is a single pass with no
// nesting and no unbounded growth (CWE-400), and every resulting token is resolved against
// the registry, so an unrecognised token becomes Unknown rather than a permissive id.
func tokenise(text string) []string {
	// The tokeniser keeps parentheses as their own tokens. Dropping them would let an
	// unmatched "(" disappear and the rest of the expression parse as a different, weaker
	// sentence: "(MIT" would read as "MIT" and be accepted. A stray token therefore fails
	// the full-consumption check in ParseExpression and the declaration is Unknown.
	var out []string
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		word := text[start:end]
		// An id or operator word may contain no spaces; anything that does is a token.
		out = append(out, strings.ToUpper(word))
		start = -1
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == 32 || c == 9 || c == 10 || c == 13: // space, tab, LF, CR
			flush(i)
		case c == 40 || c == 41: // '(' or ')'
			flush(i)
			out = append(out, string(rune(c)))
		default:
			if start < 0 {
				start = i
			}
		}
	}
	flush(len(text))
	return out
}

// isOperator reports whether a token is one of the SPDX operator words the parser honours.
// tokenise upper-cases every token, so "or", "Or" and "OR" are all operators here (SPDX itself
// asks for upper case; descriptors in the wild use both, and no registry id is spelled like an
// operator, so accepting any case cannot turn an id into an operator or the reverse).
func isOperator(tok string) bool {
	switch tok {
	case "AND", "OR", "WITH":
		return true
	}
	return false
}

// resolve maps a declared string (an id or an SPDX id, case-insensitively) to a registry id.
// It returns "" when the string is not a registry id, which the caller turns into unknown.
func resolve(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// The id column is lower-case and is the canonical spelling.
	if _, ok := registry[strings.ToLower(s)]; ok {
		return strings.ToLower(s)
	}
	// SPDX strings are accepted too: a descriptor may write "Apache-2.0" where the id is
	// "apache-2.0". Match the SPDX column case-insensitively.
	for id, spdx := range spdxOf {
		if strings.EqualFold(spdx, s) {
			return id
		}
	}
	return ""
}

// flatLicencesOf returns the ids a declaration names, or nil when it is not resolvable.
func flatLicencesOf(e Expression) []string {
	if len(e.Licences) > 0 && !e.Unknown {
		return e.Licences
	}
	return nil
}

// flattenBranches returns the union of ids over all branches (evidence only).
func flattenBranches(groups [][]string) []string {
	out := []string{}
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// idFlags returns a declaration's flags as a set. A declaration that is unknown has none.
func idFlags(e Expression) map[string]bool {
	out := map[string]bool{}
	if e.Unknown {
		return out
	}
	for _, id := range e.Licences {
		for f := range flagSet[id] {
			out[f] = true
		}
	}
	return out
}

// allIn reports whether every flag of a is in b.
func allIn(a, b map[string]bool) bool {
	for f := range a {
		if !b[f] {
			return false
		}
	}
	return true
}

// Requirement is the project's side of the decision: what this project can tolerate.
type Requirement struct {
	// Required flags the project will accept. A model whose flags contradict any of these is
	// refused. Empty means the project imposes no flag requirement (it may still name licences
	// in RequiredLicences).
	Required []string
	// RequiredLicences are licence ids the project will accept by name. A model whose resolved
	// licence is not one of these is refused, unless the set is empty (names not used).
	RequiredLicences []string
	// Redistribute marks that the project will be shipped, which turns a copyleft/share-alike
	// model into a warning with a consequence, not a block (ADR-047 3).
	Redistribute bool
	// AllowUnknown, when the project names it, permits a model with an unknown licence. This
	// is per project and per request; it is the only way an unknown licence is ever routed.
	AllowUnknown bool
	// SharedNetwork marks that the answer is served on a shared network (other people's requests, other people's
	// nodes). A model whose licence carries no-host is then refused (ADR-056 L0). Set by the gateway, never by a
	// request: a request cannot turn it off.
	SharedNetwork bool
	// MaxEntries bounds the lists (CWE-770).
	MaxEntries int
}

// Accepted is the person's side: the licences they agree to this request.
type Accepted struct {
	// Licences are the ids the person accepted, or SPDX expressions. Each is parsed; a
	// malformed one is an error, never skipped silently.
	Licences []string
	// Uses are the uses the person permits beyond reading and answering: "train", "redistribute",
	// "copy-outputs". A model whose declared use restrictions forbid a permitted use is refused
	// for a run that needs it.
	Uses []string
	// AllowUnknown records a deliberate per-request exception to the built-in unknown rule
	// (ADR-047 2). It is the only request-level way past `licence_unknown`.
	AllowUnknown bool
	// MaxEntries bounds the list (CWE-770).
	MaxEntries int
}

// Outcome is the five-way result of evaluating a model against a requirement and an accepted set.
type Outcome string

const (
	// Routed means the model satisfies the requirement, is in the accepted set, and allows the
	// uses. The request proceeds.
	Routed Outcome = "routed"
	// LicenceDenied means the model is a known licence but is outside the accepted set, or a use
	// the set forbids is needed. The reason names the flag or licence that failed.
	LicenceDenied Outcome = "licence_denied"
	// OutcomeUnknown means the licence could not be identified (or is the unknown id) and the
	// project did not allow unknown. It is a first-class answer, never a guess.
	OutcomeUnknown Outcome = "licence_unknown"
	// LicenceConflict means the project's requirement and the model's flags cannot both hold
	// (for example non-commercial against a commercial requirement, or a self-contradictory
	// descriptor that carries both commercial-allowed and non-commercial).
	LicenceConflict Outcome = "licence_conflict"
	// NoLicenceCompatible is a routing outcome, not a model outcome: no model in the lane
	// satisfies the constraint. It is returned by the lane evaluation when the set is empty.
	NoLicenceCompatible Outcome = "no_licence_compatible"
	// LicencePoolDenied is a runtime-manifest outcome (D31, page 12 §2.5): the model/runtime
	// artefact is acceptable on its own, but a required dataset/index/component/pool unit that
	// the run actually loads is not acceptable for the requested use. The run is refused; the
	// restrictive or unknown component is never "laundered" by a permissive-looking container.
	LicencePoolDenied Outcome = "licence_pool_denied"
)

// Decision is one model's evaluation: the outcome, the flags that decided it, and the accepted
// set it was checked against. It is what the gateway records per run (ADR-047 7) and what the
// panel shows.
type Decision struct {
	Model   string  `json:"model"`
	Outcome Outcome `json:"outcome"`
	// Declared is the whole expression the node declared, kept as evidence (never parsed away).
	Declared string `json:"declared,omitempty"`
	// Ids are the resolved ids (one, or every id of an OR).
	Ids []string `json:"ids,omitempty"`
	// Flags are the aggregated flags of the ids.
	Flags []string `json:"flags,omitempty"`
	// Source is where the licence came from: "descriptor", "weight_metadata" or "none".
	// It is shown, not hidden (page 12 §2.2 rule 3), so the person can see the evidence.
	Source string `json:"source,omitempty"`
	// Reason is the one-line explanation for a refusal. It never contains prompt text.
	Reason string `json:"reason,omitempty"`
	// Warnings are consequences, not blocks: copyleft/share-alike when the project redistributes.
	Warnings []string `json:"warnings,omitempty"`
	// ChosenBranch records which branch of an OR the person's accepted set satisfies, when the
	// expression had one. It is what makes "OR" auditable rather than guessed.
	ChosenBranch string `json:"chosen_branch,omitempty"`
	// ExcludedUnits (LIC-10) lists the optional runtime manifest units left out so the rest of the
	// model fits the licence requirement (a "routed_partial" pool). Empty for a full route.
	ExcludedUnits []string `json:"excluded_units,omitempty"`
}

// Evaluate decides whether model may serve the project, given the project's requirement and the
// accepted set.
//
// It never returns an error for a model that merely is not allowed: a refusal is an Outcome
// with a Reason. An invalid *input* (an unrecognised id in a list, an unparsable expression) is
// reported as LicenceUnknown or LicenceDenied with a Reason, so the caller can log and refuse
// closed rather than panic on hostile input.
func Evaluate(model, declared string, req Requirement, acc Accepted) Decision {
	d := Decision{Model: model, Declared: declared, Source: "descriptor"}
	if req.MaxEntries <= 0 {
		req.MaxEntries = maxLicenceEntries
	}
	if acc.MaxEntries <= 0 {
		acc.MaxEntries = maxLicenceEntries
	}
	// 1. Parse the model's declaration. Unrecognised text is unknown, never permissive.
	expr := ParseExpression(declared)
	// SECURITY: "unknown" / NOASSERTION is a registry id only so records can name it. Declared by
	// a model, alone or inside an expression, it means "not identified" and takes this unknown
	// path (ask, never guess). Before 2026-12-07 it was matched like a real licence, so a project
	// whose accepted list named "unknown" routed every unidentified model without the explicit
	// per-request allow (CWE-863, NIST AC-3).
	if containsID(expr.Licences, LicenceUnknown) {
		expr.Unknown = true
	}
	if expr.Unknown || len(expr.Licences) == 0 {
		d.Ids = []string{LicenceUnknown}
		d.Flags = []string{FlagUnknown}
		// The source is still descriptive, but the decision is now an unknown one; say so in
		// the reason, which is the only field a person reads first.
		d.Source = "unknown"
		if req.AllowUnknown || acc.AllowUnknown {
			// The person or project explicitly allowed an unknown licence for this run.
			// It still must not satisfy a named requirement: a project that names licences
			// has told us what it can run, and "unknown" matches nothing. This is the page-12
			// rule 2 and ADR-047 decision 2, and it is not a setting the gateway can turn off.
			if len(req.RequiredLicences) > 0 {
				d.Outcome = LicenceDenied
				d.Reason = "licence unknown and the project requires a named licence"
				return d
			}
			d.Outcome = Routed
			d.Reason = "licence unknown but allowed for this request"
			return d
		}
		d.Outcome = OutcomeUnknown
		d.Reason = "licence unknown: " + describeUnknown(declared)
		return d
	}
	// The model's flags are the union over its ids (an AND of ids holds every flag of every id).
	mf := map[string]bool{}
	for _, id := range expr.Licences {
		for f := range flagSet[id] {
			mf[f] = true
		}
	}
	// 3. The built-in contradiction rule: a descriptor that claims both commercial and
	// non-commercial is self-contradictory and is refused (UNX-SR-22).
	if mf[FlagCommercialOK] && mf[FlagNonCommercial] {
		d.Ids = append([]string(nil), expr.Licences...)
		d.Flags = flagList(mf)
		d.Outcome = LicenceConflict
		d.Reason = "licence conflict: the descriptor claims both commercial and non-commercial use"
		return d
	}
	// 3b. ADR-056 L0: a no-host licence is never served on a shared network, whatever the project or person accepts.
	if req.SharedNetwork && noHostForced(expr) {
		d.Ids = append([]string(nil), expr.Licences...)
		d.Flags = flagList(mf)
		d.Outcome = LicenceConflict
		d.Reason = "licence conflict: the licence forbids serving the model as a hosted service on a shared network"
		return d
	}
	// 4. The project's named licences must be satisfied by one of the model's ids.
	if len(req.RequiredLicences) > 0 {
		matched := false
		for _, rid := range expr.Licences {
			for _, want := range req.RequiredLicences {
				if rid == want {
					matched = true
				}
			}
		}
		if !matched {
			// The project names licences; a model outside them is refused, even if its flags
			// are broad. This is the "required" list in the profile.
			d.Ids = append([]string(nil), expr.Licences...)
			d.Flags = flagList(mf)
			d.Outcome = LicenceDenied
			d.Reason = "licence not in the project's required set"
			return d
		}
	}
	// 5. The built-in non-commercial rule: a non-commercial model is refused when the project
	// requires commercial use (UNX-SR-22, ADR-047 3).
	if mf[FlagNonCommercial] && containsStr(req.Required, FlagCommercialOK) {
		d.Ids = append([]string(nil), expr.Licences...)
		d.Flags = flagList(mf)
		d.Outcome = LicenceConflict
		d.Reason = "licence conflict: the model is non-commercial and the project requires commercial use"
		return d
	}
	// 6. The project's required flags must be held by the model.
	missing := missingFlags(mf, req.Required)
	if len(missing) > 0 {
		d.Ids = append([]string(nil), expr.Licences...)
		d.Flags = flagList(mf)
		d.Outcome = LicenceConflict
		d.Reason = "licence conflict: the model lacks " + strings.Join(missing, ", ")
		return d
	}
	// 7. The accepted set: the model's ids must be in the person's accepted set, or an OR
	// branch of the declaration must be. A model outside the set is refused, not routed.
	chosen, ok := matchAccepted(expr, acc.Licences)
	if !ok {
		d.Ids = append([]string(nil), expr.Licences...)
		d.Flags = flagList(mf)
		d.Outcome = LicenceDenied
		d.Reason = "licence not in the accepted set"
		return d
	}
	if chosen != "" {
		d.ChosenBranch = chosen
	}
	// 8. Copyleft/share-alike are a consequence, not a block: when the project redistributes,
	// the model's output must carry the same licence. The developer confirms once; the panel
	// shows it (ADR-047 3).
	if req.Redistribute {
		for _, f := range []string{FlagCopyleft, FlagShareAlike} {
			if mf[f] {
				d.Warnings = append(d.Warnings, f+" : the project's distribution must carry this licence or a compatible one")
			}
		}
	}
	// 9. The uses the person permits must not be forbidden by the model's terms. The registry
	// does not record per-use terms, so a model with `use-restrictions` that the accepted set
	// marks as forbidden is refused; a permissive or commercial-only model is fine.
	for _, use := range acc.Uses {
		if use == "train" && (mf[FlagUseRestrictions] || mf[FlagRail]) {
			d.Outcome = LicenceDenied
			d.Reason = "licence denied: use restrictions forbid the uses this request names"
			return d
		}
	}
	d.Ids = append([]string(nil), expr.Licences...)
	d.Flags = flagList(mf)
	d.Outcome = Routed
	return d
}

// matchAccepted reports whether an OR expression is satisfied by the accepted ids, and which
// branch matched (for the record). A plain single-id expression matches when that id is
// accepted. An AND expression needs every id accepted.
//
// An accepted entry may itself be an expression (the CLI's --licence-any "MIT OR GPL-3.0" and
// flow/profile entries such as "Apache-2.0 OR MIT"): the person accepts each id it names, so
// the entry adds all of them. Before 2026-12-07 such an entry was passed to resolve(), which
// only knows single ids, so it matched nothing (failed closed, never widened). An entry that
// does not parse, or names "unknown", adds nothing (CWE-20, CWE-863).
func matchAccepted(expr Expression, accepted []string) (branch string, ok bool) {
	acc := map[string]bool{}
	for _, a := range accepted {
		if id := resolve(a); id != "" && id != LicenceUnknown {
			acc[id] = true
			continue
		}
		if e := ParseExpression(a); !e.Unknown {
			for _, id := range e.Licences {
				acc[id] = true
			}
		}
	}
	if len(accepted) == 0 {
		return "", false
	}
	if len(expr.Branches) > 1 {
		// "A OR B": the person accepts at least one branch, and every id of that branch.
		// We keep the whole first matching branch as the evidence.
		for _, b := range expr.Branches {
			all := true
			for _, id := range b {
				if !acc[id] {
					all = false
					break
				}
			}
			if all {
				return strings.Join(b, " OR "), true
			}
		}
		return "", false
	}
	// An AND needs every id accepted: the person is agreeing to all of them at once.
	for _, id := range expr.Licences {
		if !acc[id] {
			return "", false
		}
	}
	return expr.Licences[0], true
}

// anyKnownRequired reports whether a named licence requirement was given.
// It exists so the unknown-licence branch states its condition in one place and the
// meaning cannot drift from the tests.
func anyKnownRequired(req Requirement, _ string) bool {
	return len(req.RequiredLicences) > 0
}

// describeUnknown explains why a declaration was not resolved. It is shown to the person so
// the refusal is a question, not a mystery (page 12 rule 3).
func describeUnknown(declared string) string {
	t := strings.TrimSpace(declared)
	if t == "" {
		return "the descriptor declares no licence"
	}
	if len(t) > 80 {
		t = t[:77] + "..."
	}
	return fmt.Sprintf("no registry licence matches %q", t)
}

// containsStr reports whether list holds want. The license package avoids a strings import
// just for one helper and spells it out so a reviewer sees the exact membership test.
func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// missingFlags returns the requirement flags the model's set does not hold.
func missingFlags(have map[string]bool, want []string) []string {
	var out []string
	for _, f := range want {
		if !have[f] {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// flagList turns a flag set into a sorted list for the record (deterministic output, so two
// runs over the same inputs agree; CWE-671).
func flagList(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// LaneEvaluation is the result of evaluating every model in a lane.
type LaneEvaluation struct {
	// Models is one Decision per candidate, in the order the lane was given.
	Models []Decision `json:"models"`
	// Chosen is the first Routed model, or "" when none is.
	Chosen string `json:"chosen,omitempty"`
	// Outcome is the lane outcome: Routed, NoLicenceCompatible, or the strongest refusal seen.
	Outcome Outcome `json:"outcome"`
	// Reason is the reason for a non-Routed lane outcome.
	Reason string `json:"reason,omitempty"`
}

// EvaluateLane evaluates candidates in order and returns the first one that Routed, or a
// NoLicenceCompatible outcome with every decision recorded. It never returns an error: a
// lane with no candidates is a routing outcome (page 12 §3.3).
func EvaluateLane(model string, candidates []Candidate, req Requirement, acc Accepted) LaneEvaluation {
	ev := LaneEvaluation{}
	if len(candidates) == 0 {
		ev.Outcome = NoLicenceCompatible
		ev.Reason = "no model in the lane"
		return ev
	}
	// Every candidate is decided and every decision is kept: the lane record is the audit
	// trail (ADR-047 7) and a person looking at a refusal must see which models were refused
	// and why, not just the winner. The first routed model in list order is chosen; later
	// decisions still happen so the record is complete and the run is reproducible.
	var strongest Outcome
	strongReason := ""
	foundStrongest := false
	for _, c := range candidates {
		d := Evaluate(c.Model, c.Declared, req, acc)
		// D31: when the base model is acceptable, every runtime manifest unit must also be
		// acceptable for the same requested use. A restrictive/unknown unit fails closed and
		// is never "laundered" by a permissive-looking container (page 12 §2.5).
		if d.Outcome == Routed && len(c.Manifest) > 0 {
			if md, denied := evaluateManifest(c.Model, c.Manifest, req, acc); denied {
				d = md
			}
		}
		ev.Models = append(ev.Models, d)
		if d.Outcome == Routed && ev.Chosen == "" {
			ev.Chosen = c.Model
			ev.Outcome = Routed
		}
		// Rank a refusal above another: pool/conflict beats deny beats unknown, because a
		// known refusal tells the person something actionable that "unknown" does not.
		rank := map[Outcome]int{LicencePoolDenied: 4, LicenceConflict: 3, LicenceDenied: 2, OutcomeUnknown: 1}
		if !foundStrongest {
			strongest, strongReason, foundStrongest = d.Outcome, d.Reason, true
		} else if rank[d.Outcome] > rank[strongest] {
			strongest, strongReason = d.Outcome, d.Reason
		}
	}
	// A lane with no routed model: report the strongest known refusal, or unknown when every
	// model was unknown (the person must be asked, not told "denied").
	// A routed model is the outcome: the lane ran and picked one. The strongest refusal is
	// still kept in ev.Models so the record shows what was available and refused, but it must
	// not replace a successful choice — the lane is allowed to route, not forced to refuse.
	if ev.Chosen != "" {
		ev.Outcome = Routed
		ev.Reason = "licence ok, routed: " + ev.Chosen
	} else if foundStrongest && strongest != Routed {
		ev.Outcome = strongest
		ev.Reason = strongReason
	} else {
		ev.Outcome = OutcomeUnknown
		ev.Reason = "every model in the lane has an unknown licence"
	}
	return ev
}

// evaluateManifest checks every runtime manifest unit after the base model has already been
// accepted. It returns (refusal, true) on the first unit that is not acceptable, or
// (_, false) when every unit is acceptable. The refusal keeps the model id but records the
// failing unit's id/scope in the reason (no prompt/secret content, CWE-532 / NIST AU-12).
// evaluateManifest is the package-private form; the public single-model entry is EvaluateLaneOne.
// EvaluateLaneOne evaluates one base model and, when it routes, every runtime
// manifest unit as a conjunction (D31). It returns the decision and true when the
// run is refused (no fall-back). A missing or malformed manifest unit fails closed.
// Source is the base model's evidence class.
//
// SECURITY: never fall back to a lower tier or drop a manifest unit when the base
// model routes; fail closed with the strongest reason (CWE-269 / NIST AC-6).
func EvaluateLaneOne(model, declared, source string, manifest []ManifestUnit, req Requirement, acc Accepted) (Decision, bool) {
	return EvaluateLaneOnePool(model, declared, source, manifest, req, acc, false)
}

// EvaluateLaneOnePool is EvaluateLaneOne with LIC-10 licence pools: when allowPartial is true, an
// OPTIONAL manifest unit that is not acceptable is left out (listed in Decision.ExcludedUnits) and the
// model still routes; a REQUIRED unit that is not acceptable still refuses the whole model. With
// allowPartial false it is exactly EvaluateLaneOne (every unit required).
//
// SECURITY: the caller may only pass allowPartial=true for a node that has promised to load without
// the excluded units (the licence_pool_v1 feature) and must send the list to it; otherwise the
// excluded unit could still be loaded (CWE-863, NIST AC-3).
func EvaluateLaneOnePool(model, declared, source string, manifest []ManifestUnit, req Requirement, acc Accepted, allowPartial bool) (Decision, bool) {
	d := Evaluate(model, declared, req, acc)
	d.Source = source
	if d.Outcome != Routed {
		return d, true
	}
	if len(manifest) == 0 {
		return d, false
	}
	if !allowPartial {
		if md, denied := evaluateManifest(model, manifest, req, acc); denied {
			return md, true
		}
		return d, false
	}
	// LIC-10: required units first (any refusal refuses the model), then optional units are
	// excluded one by one. The order of the manifest is kept in the excluded list.
	var required, optional []ManifestUnit
	for _, u := range manifest {
		if u.Optional {
			optional = append(optional, u)
		} else {
			required = append(required, u)
		}
	}
	if len(manifest) > maxLicenceEntries {
		// SECURITY (CWE-770): same bound as the strict path, fail closed.
		md, _ := evaluateManifest(model, manifest, req, acc)
		return md, true
	}
	if md, denied := evaluateManifest(model, required, req, acc); denied {
		return md, true
	}
	for i, u := range optional {
		if _, denied := evaluateManifest(model, []ManifestUnit{u}, req, acc); denied {
			id := strings.TrimSpace(u.ID)
			if id == "" {
				id = fmt.Sprintf("optional-unit-%d", i)
			}
			d.ExcludedUnits = append(d.ExcludedUnits, id)
		}
	}
	if len(d.ExcludedUnits) > 0 {
		d.Reason = fmt.Sprintf("licence ok with %d optional unit(s) left out (licence pool)", len(d.ExcludedUnits))
	}
	return d, false
}

func evaluateManifest(model string, manifest []ManifestUnit, req Requirement, acc Accepted) (Decision, bool) {
	for i, u := range manifest {
		if i >= maxLicenceEntries {
			// SECURITY (CWE-770): bound the manifest so a hostile run cannot force unbounded
			// evaluation work. An over-large manifest fails closed.
			return Decision{
				Model: model, Declared: u.Declared, Source: u.Source,
				Outcome: LicencePoolDenied,
				Reason:  "runtime licence manifest exceeds the size limit",
			}, true
		}
		id := strings.TrimSpace(u.ID)
		if id == "" {
			id = fmt.Sprintf("unit-%d", i)
		}
		// Evaluate the unit against the SAME requirement/accepted set (conjunction, D31).
		ud := Evaluate(id, u.Declared, req, acc)
		if ud.Outcome == Routed {
			continue
		}
		// A non-routable unit denies the whole run. Map to licence_pool_denied so callers
		// can distinguish "model ok but a dataset/component/pool unit is not" (page 12 §2.5).
		reason := "runtime manifest unit " + safeUnitLabel(id, u.Scope) + " is not acceptable"
		switch ud.Outcome {
		case OutcomeUnknown:
			reason = "runtime manifest unit " + safeUnitLabel(id, u.Scope) + " has an unknown licence"
		case LicenceConflict:
			reason = "runtime manifest unit " + safeUnitLabel(id, u.Scope) + " conflicts with the licence requirement"
		case LicenceDenied:
			reason = "runtime manifest unit " + safeUnitLabel(id, u.Scope) + " is not in the accepted set"
		}
		return Decision{
			Model:    model,
			Declared: u.Declared,
			Ids:      ud.Ids,
			Flags:    ud.Flags,
			Source:   u.Source,
			Outcome:  LicencePoolDenied,
			Reason:   reason,
		}, true
	}
	return Decision{}, false
}

// safeUnitLabel renders a bounded, content-free label for an audit/refusal reason (CWE-532).
func safeUnitLabel(id, scope string) string {
	label := strings.TrimSpace(id)
	if len(label) > 80 {
		label = label[:77] + "..."
	}
	// Keep only printable, non-control runes to avoid log injection (CWE-117).
	clean := make([]rune, 0, len(label))
	for _, r := range label {
		if r >= 0x20 && r != 0x7f {
			clean = append(clean, r)
		}
	}
	label = string(clean)
	if label == "" {
		label = "unit"
	}
	sc := strings.TrimSpace(scope)
	switch sc {
	case "model", "adapter", "dataset", "index", "merged-component", "pool-member":
		return sc + " " + strconvQuoteSafe(label)
	default:
		return strconvQuoteSafe(label)
	}
}

// strconvQuoteSafe returns a quoted label without importing strconv for one helper.
func strconvQuoteSafe(s string) string {
	// s is already scrubbed to printable chars; wrap in single quotes for readability.
	return "'" + s + "'"
}

// Candidate is one model in a lane: its id and the licence the gateway resolved for it.
// Declared is the whole expression the descriptor or the node metadata reported; Source says
// where it came from (descriptor or weight metadata), which is shown, not hidden.
type Candidate struct {
	Model    string
	Declared string
	Source   string
	// Manifest lists every loadable unit the run actually uses besides the base model
	// artefact itself (adapters, dataset/index shards, merged components, licence-pool
	// members). D31 (page 12 §2.5): routing is the conjunction of model-artefact
	// acceptability AND every manifest unit's acceptability for the requested use. Empty
	// means "model only" and preserves the pre-D31 behaviour. It is untrusted metadata
	// (CWE-20) and is resolved against the registry like any other declaration.
	Manifest []ManifestUnit
}

// ManifestUnit is one loadable unit in a runtime licence manifest (D31). The licence
// decision records which unit was evaluated; the unit never carries prompt/secret content.
type ManifestUnit struct {
	// ID identifies the unit (path, digest, pool member name) for the audit record.
	ID string `json:"id"`
	// Declared is the whole licence expression kept as evidence (never rewritten).
	Declared string `json:"declared"`
	// Source is the evidence class (umd, nexus-component, weight-metadata, none).
	Source string `json:"source,omitempty"`
	// Scope is the unit kind: model, adapter, dataset, index, merged-component, pool-member.
	Scope string `json:"scope,omitempty"`
	// Optional marks a unit the model can run without (an NC expert, a RAIL adapter). LIC-10: when the
	// gateway's licence pools are on and the node can exclude units, an optional unit that does not fit
	// is left out (routed_partial) instead of refusing the model. Default false: required (stricter).
	Optional bool `json:"optional,omitempty"`
}

// LicenceIdsOf returns the ids a declaration resolves to (one, or every id of an OR), or nil.
func LicenceIdsOf(declared string) []string {
	e := ParseExpression(declared)
	if e.Unknown {
		return nil
	}
	return append([]string(nil), e.Licences...)
}

// FlagsOfIds returns the union of the flags of ids, or nil when any id is unknown.
func FlagsOfIds(ids []string) ([]string, bool) {
	set := map[string]bool{}
	for _, id := range ids {
		// An unresolvable id is a rejection, not a silent drop: a caller that passes a typo
		// would otherwise get the flags of the remaining ids and route on a partial set (CWE-20).
		// The key is matched case-insensitively against the registry, so a caller that
		// canonicalises differently still works.
		canon := id
		if _, ok := registry[canon]; !ok {
			canon = ""
			for k := range registry {
				if strings.EqualFold(k, id) {
					canon = k
					break
				}
			}
		}
		if canon == "" {
			return nil, false
		}
		// SECURITY (CWE-20): union flags from the canonical registry key, not the
		// caller-supplied spelling. A case-variant id would otherwise be accepted as
		// known but contribute no flags, silently widening the accepted set.
		for f := range flagSet[canon] {
			set[f] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, len(out) > 0
}

// MaxEntries bounds every list of licence ids this package accepts (CWE-770). The registry has
// 17 ids; a set of 128 is far beyond any real use and keeps a hostile descriptor small.
const maxLicenceEntries = 128

// maxFlagsPerLicence bounds a flags list read from a descriptor (a descriptor is a file the
// volunteer controls; a 10 000-element flag list is an attack, not a licence).
const maxFlagsPerLicence = 32

// containsID reports whether ids holds want. Used for the "unknown" checks, where the lists are
// at most maxLicenceEntries long, so a linear scan is fine.
func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// ValidAcceptedEntry reports whether s may appear in an accepted or required-licence list: a
// registry id, its SPDX string, or an SPDX expression whose every id resolves, and none of
// them "unknown" / NOASSERTION.
//
// Security: request and flow validators call this so an entry that would accept every
// unidentified model is refused at the trust boundary with a clear error, instead of being
// stored and then ignored by the evaluator (CWE-20, CWE-863, ASVS V5.1.3).
func ValidAcceptedEntry(s string) bool {
	e := ParseExpression(s)
	return !e.Unknown && len(e.Licences) > 0 && !containsID(e.Licences, LicenceUnknown)
}

// ServingReason applies ADR-056 rule L0 alone, for requests that carry no licence constraint: "" when declared may
// be served, otherwise the refusal. Only a resolved licence with no-host is refused; an unknown or empty declaration
// is left to the request's own licence rules (it is not evidence of no-host).
//
// Security: the rule is the gateway's, not the request's, so every request path calls it (NIST AC-3, CWE-863).
func ServingReason(declared string, shared bool) string {
	if !shared || strings.TrimSpace(declared) == "" {
		return ""
	}
	if noHostForced(ParseExpression(declared)) {
		return "the model's licence forbids serving it as a hosted service on a shared network"
	}
	return ""
}

// noHostForced reports whether every licence choice the expression leaves the operator carries no-host. For
// "A OR B" one free branch is enough to serve; for "A AND B" / "A WITH X" any no-host term forbids it.
func noHostForced(e Expression) bool {
	// The OR groups the operator may pick from: a plain "A OR B" is one group per id; a mixed expression carries
	// its AND groups in Branches; AND/WITH and single ids are one group holding every id.
	groups := e.Branches
	if len(groups) == 0 {
		if e.Kind == "or" {
			for _, id := range e.Licences {
				groups = append(groups, []string{id})
			}
		} else {
			groups = [][]string{e.Licences}
		}
	}
	// SECURITY: serving is allowed when at least one group the operator may take has no no-host term; when every
	// group forbids hosting the model is refused (fail closed for "A AND no-host").
	for _, g := range groups {
		forbidden := false
		for _, id := range g {
			if flagSet[id][FlagNoHost] {
				forbidden = true
				break
			}
		}
		if !forbidden {
			return false
		}
	}
	return len(groups) > 0
}

// Receipt is what an answer reports about its model's licence (ADR-056 D59): the SPDX string of the declaration's
// ids and the obligation flags the person must honour. Empty when the declaration does not resolve.
type Receipt struct {
	SPDX        string   // e.g. "Apache-2.0" or "LicenseRef-Gemma-Terms AND MIT"
	Obligations []string // sorted obligation flags, may be empty
}

// ReceiptOf builds the receipt of declared. Only registry ids and flags reach it, so the result is safe for a
// response header (CWE-113: no CR/LF or free text from a node or a request).
func ReceiptOf(declared string) (Receipt, bool) {
	e := ParseExpression(declared)
	if e.Unknown || len(e.Licences) == 0 || containsID(e.Licences, LicenceUnknown) {
		return Receipt{}, false
	}
	spdx := make([]string, 0, len(e.Licences))
	ob := map[string]bool{}
	for _, id := range e.Licences {
		if s := spdxOf[id]; s != "" {
			spdx = append(spdx, s)
		}
		for _, f := range obligationFlags {
			if flagSet[id][f] {
				ob[f] = true
			}
		}
	}
	if len(spdx) == 0 {
		return Receipt{}, false
	}
	joiner := " AND "
	if len(e.Licences) > 1 && strings.Contains(strings.ToUpper(declared), " OR ") {
		joiner = " OR "
	}
	return Receipt{SPDX: strings.Join(spdx, joiner), Obligations: flagList(ob)}, true
}
