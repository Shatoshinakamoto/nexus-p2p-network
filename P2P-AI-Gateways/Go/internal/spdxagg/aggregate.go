// =============================================================================
// File: P2P-AI-Gateways/Go/internal/spdxagg/aggregate.go
// Purpose: 17-licence / 11-flag SPDX registry and AND-conjunction aggregator
//          (docs/brainstorm/Brainstormed.md:253, D29).
// Security:
//   - CWE-20 / legal compliance: any unmapped SPDX identifier becomes "unknown"
//     (strictest policy), and AND takes the worst flag on every axis.
// =============================================================================

package spdxagg

import "strings"

// Severity ranks restriction level for conservative AND aggregation.
type Severity int

const (
	Allow Severity = iota
	Notice
	Restrict
	Unknown
)

// Flags summarizes obligations across 11 compliance dimensions.
type Flags struct {
	Commercial      Severity
	Redistribute    Severity
	Modify          Severity
	Sublicense      Severity
	PatentGrant     Severity
	ShareAlike      Severity
	Attribution     Severity
	DiscloseSource  Severity
	NetworkCopyleft Severity
	FieldOfUse      Severity
	EvalOnly        Severity
}

// Entry holds the canonical SPDX ID and its 11 obligation flags.
type Entry struct {
	ID    string
	Flags Flags
}

var permissive = Flags{Commercial: Allow, Redistribute: Allow, Modify: Allow, Sublicense: Allow, PatentGrant: Allow, ShareAlike: Allow, Attribution: Notice, DiscloseSource: Allow, NetworkCopyleft: Allow, FieldOfUse: Allow, EvalOnly: Allow}
var permissiveNoPat = Flags{Commercial: Allow, Redistribute: Allow, Modify: Allow, Sublicense: Allow, PatentGrant: Notice, ShareAlike: Allow, Attribution: Notice, DiscloseSource: Allow, NetworkCopyleft: Allow, FieldOfUse: Allow, EvalOnly: Allow}
var copyleftWeak = Flags{Commercial: Allow, Redistribute: Notice, Modify: Notice, Sublicense: Restrict, PatentGrant: Allow, ShareAlike: Restrict, Attribution: Notice, DiscloseSource: Restrict, NetworkCopyleft: Allow, FieldOfUse: Allow, EvalOnly: Allow}
var copyleftStrong = Flags{Commercial: Allow, Redistribute: Restrict, Modify: Restrict, Sublicense: Restrict, PatentGrant: Allow, ShareAlike: Restrict, Attribution: Notice, DiscloseSource: Restrict, NetworkCopyleft: Allow, FieldOfUse: Allow, EvalOnly: Allow}
var copyleftNet = Flags{Commercial: Allow, Redistribute: Restrict, Modify: Restrict, Sublicense: Restrict, PatentGrant: Allow, ShareAlike: Restrict, Attribution: Notice, DiscloseSource: Restrict, NetworkCopyleft: Restrict, FieldOfUse: Allow, EvalOnly: Allow}
var sourceAvail = Flags{Commercial: Restrict, Redistribute: Restrict, Modify: Notice, Sublicense: Restrict, PatentGrant: Notice, ShareAlike: Allow, Attribution: Notice, DiscloseSource: Notice, NetworkCopyleft: Allow, FieldOfUse: Restrict, EvalOnly: Allow}
var nonComm = Flags{Commercial: Restrict, Redistribute: Notice, Modify: Notice, Sublicense: Restrict, PatentGrant: Notice, ShareAlike: Notice, Attribution: Notice, DiscloseSource: Allow, NetworkCopyleft: Allow, FieldOfUse: Restrict, EvalOnly: Restrict}
var allUnknown = Flags{Commercial: Unknown, Redistribute: Unknown, Modify: Unknown, Sublicense: Unknown, PatentGrant: Unknown, ShareAlike: Unknown, Attribution: Unknown, DiscloseSource: Unknown, NetworkCopyleft: Unknown, FieldOfUse: Unknown, EvalOnly: Unknown}

var registry = map[string]Flags{
	"MIT":                permissiveNoPat,
	"Apache-2.0":         permissive,
	"BSD-2-Clause":       permissiveNoPat,
	"BSD-3-Clause":       permissiveNoPat,
	"ISC":                permissiveNoPat,
	"Zlib":               permissiveNoPat,
	"Unlicense":          permissiveNoPat,
	"CC0-1.0":            permissiveNoPat,
	"CC-BY-4.0":          permissiveNoPat,
	"CC-BY-NC-4.0":       nonComm,
	"LGPL-2.1-only":      copyleftWeak,
	"MPL-2.0":            copyleftWeak,
	"GPL-2.0-only":       copyleftStrong,
	"GPL-3.0-only":       copyleftStrong,
	"AGPL-3.0-only":      copyleftNet,
	"BSL-1.1":            sourceAvail,
	"LicenseRef-Unknown": allUnknown,
}

// RegistrySize returns the exact count of compiled-in SPDX entries (17).
func RegistrySize() int {
	return len(registry)
}

// Lookup resolves an SPDX identifier, mapping any unmapped string to "unknown" with strictest flags.
func Lookup(id string) Entry {
	trimmed := strings.TrimSpace(id)
	if f, ok := registry[trimmed]; ok {
		return Entry{ID: trimmed, Flags: f}
	}
	return Entry{ID: "unknown", Flags: allUnknown}
}

func worst(a, b Severity) Severity {
	if b > a {
		return b
	}
	return a
}

// AggregateAND merges two licence flag vectors by taking the strictest flag on every axis.
func AggregateAND(a, b Flags) Flags {
	return Flags{
		Commercial:      worst(a.Commercial, b.Commercial),
		Redistribute:    worst(a.Redistribute, b.Redistribute),
		Modify:          worst(a.Modify, b.Modify),
		Sublicense:      worst(a.Sublicense, b.Sublicense),
		PatentGrant:     worst(a.PatentGrant, b.PatentGrant),
		ShareAlike:      worst(a.ShareAlike, b.ShareAlike),
		Attribution:     worst(a.Attribution, b.Attribution),
		DiscloseSource:  worst(a.DiscloseSource, b.DiscloseSource),
		NetworkCopyleft: worst(a.NetworkCopyleft, b.NetworkCopyleft),
		FieldOfUse:      worst(a.FieldOfUse, b.FieldOfUse),
		EvalOnly:        worst(a.EvalOnly, b.EvalOnly),
	}
}
