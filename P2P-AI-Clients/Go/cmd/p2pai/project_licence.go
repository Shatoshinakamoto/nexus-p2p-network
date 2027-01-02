package main

// project_licence.go — detect a project's own licence and suggest the model licences it would
// normally accept (licence auto-detection, LIC-8; brainstorm page 12 §2.1–2.3, ADR-046).
//
// Purpose: `p2pai chat --licence-from-project DIR` reads the project's licence (LICENSE /
// COPYING files by stable phrases, then package.json / Cargo.toml / pyproject.toml `license`) and
// turns it into a *suggested* accepted set, so a person does not have to know which model licences
// fit their project. The suggestion is printed so it can be checked; explicit --licence flags
// always win over it, and an unknown project licence suggests nothing (the command stops and asks
// for --licence instead).
//
// Inputs / trust boundary: files in a folder the person named. They are untrusted: only fixed file
// names are opened, links and non-regular files are skipped, each read is capped at 256 KiB, and
// nothing in them is executed or evaluated (CWE-22, CWE-59, CWE-400).
// Outputs: a registry id (or "unknown"), the evidence (file names only, never full paths, CWE-200)
// and the suggested ids.
//
// Security controls:
//   - fail closed (CWE-20): two sources that disagree, two licence texts in one file, an
//     unmapped id or an SPDX expression with several licences all give "unknown";
//   - narrow only (CWE-863, NIST AC-6): the suggestion is only used when the person passed no
//     --licence; the gateway still enforces the project's flow licence block;
//   - the fingerprint and suggestion tables mirror nexus-engine
//     crates/nexus-detect/src/licence_detect.rs and docs/features/licence-routing.md §Project
//     licence detection; registry ids come from licenceInfoMirror (CI sync-checked).
//
// Dependencies: standard library only.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// projectLicenceMaxBytes caps every file read for detection (CWE-400).
const projectLicenceMaxBytes = 256 << 10

// projectLicenceFiles are the fixed licence-file names looked for (case-insensitive).
var projectLicenceFiles = []string{"license", "license.md", "license.txt", "licence", "licence.md",
	"licence.txt", "copying", "copying.md", "copying.txt"}

// licenceFingerprints identify a licence text by phrases that must all appear (lower-cased,
// whitespace collapsed). Most specific first. Mirrors nexus-engine licence_detect.rs.
var licenceFingerprints = []struct {
	id      string
	phrases []string
}{
	{"agpl-3.0", []string{"gnu affero general public license", "version 3"}},
	{"lgpl-3.0", []string{"gnu lesser general public license", "version 3"}},
	{"gpl-3.0", []string{"gnu general public license", "version 3"}},
	{"apache-2.0", []string{"apache license", "version 2.0"}},
	{"mit", []string{"permission is hereby granted, free of charge"}},
	{"bsd-3-clause", []string{"redistribution and use in source and binary forms", "neither the name of"}},
	{"cc0-1.0", []string{"cc0 1.0 universal"}},
	{"cc-by-nc-sa-4.0", []string{"attribution-noncommercial-sharealike 4.0"}},
	{"cc-by-nc-4.0", []string{"attribution-noncommercial 4.0"}},
	{"cc-by-sa-4.0", []string{"attribution-sharealike 4.0"}},
	{"cc-by-4.0", []string{"attribution 4.0 international"}},
	{"openrail++", []string{"openrail++"}},
	{"creativeml-openrail-m", []string{"creativeml open rail-m"}},
	{"llama3.2", []string{"llama 3.2 community license"}},
	{"llama3.1", []string{"llama 3.1 community license"}},
	{"llama3.3", []string{"llama 3.3 community license"}},
	{"llama4", []string{"llama 4 community license"}},
	{"qwen", []string{"qwen license agreement"}},
	{"qwen-research", []string{"qwen research license agreement"}},
	{"stabilityai-ai-community", []string{"stability ai community license agreement"}},
	{"deepseek", []string{"deepseek license agreement"}},
	{"mrl", []string{"mistral ai research license"}},
	{"mnpl-0.1", []string{"mistral ai non-production license"}},
	{"ltx-2-community", []string{"ltx-2 community license agreement"}},
	{"ltx-2x-community", []string{"ltx-2.x community license agreement"}},
	{"gemma", []string{"gemma terms of use"}},
	{"flux-1-dev-non-commercial-license", []string{"flux.1 [dev] non-commercial license"}},
}

// licenceSubsumes lists families whose text embeds another family's phrases.
var licenceSubsumes = map[string][]string{
	"agpl-3.0":        {"gpl-3.0"},
	"lgpl-3.0":        {"gpl-3.0"},
	"cc-by-nc-sa-4.0": {"cc-by-4.0", "cc-by-sa-4.0", "cc-by-nc-4.0"},
	"cc-by-nc-4.0":    {"cc-by-4.0"},
	"cc-by-sa-4.0":    {"cc-by-4.0"},
	// The LTX-2.x agreement names the Apache licence of the CODE; the weights are not under it.
	"ltx-2x-community": {"apache-2.0"},
}

// permissiveSuggestion is what any project can accept without new obligations beyond attribution.
var permissiveSuggestion = []string{"apache-2.0", "mit", "bsd-3-clause", "cc0-1.0", "cc-by-4.0"}

// identifyLicenceText returns the registry id a licence text matches, or "" when none or more
// than one unrelated family matches (never a guess, CWE-20).
func identifyLicenceText(text string) string {
	if len(text) > projectLicenceMaxBytes {
		text = text[:projectLicenceMaxBytes]
	}
	norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	var hits []string
	for _, fp := range licenceFingerprints {
		all := true
		for _, p := range fp.phrases {
			if !strings.Contains(norm, p) {
				all = false
				break
			}
		}
		if all {
			hits = append(hits, fp.id)
		}
	}
	sub := map[string]bool{}
	for _, h := range hits {
		for _, s := range licenceSubsumes[h] {
			sub[s] = true
		}
	}
	var kept []string
	for _, h := range hits {
		if !sub[h] {
			kept = append(kept, h)
		}
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return ""
}

// resolveDeclaredLicence maps one declared licence string (registry id or SPDX id, any case) to a
// registry id, or "" for anything else (expressions, "other", unknown ids).
func resolveDeclaredLicence(declared string) string {
	d := strings.TrimSpace(declared)
	if d == "" || len(d) > 512 {
		return ""
	}
	low := strings.ToLower(d)
	for id, info := range licenceInfoMirror {
		if id == "unknown" {
			continue
		}
		if low == id || low == strings.ToLower(info.Spdx) {
			return id
		}
	}
	return ""
}

// readSmallProjectFile opens a fixed-name child of dir as a regular, non-link file under the cap.
func readSmallProjectFile(dir, name string) (string, bool) {
	p := filepath.Join(dir, name)
	// SECURITY (CWE-59): Lstat refuses symbolic links before opening.
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > projectLicenceMaxBytes {
		return "", false
	}
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	// SECURITY (CWE-367): re-check the opened handle.
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, projectLicenceMaxBytes))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// tomlLicence reads `license = "..."` or `license = { text = "..." }` from [package]/[project].
func tomlLicence(text string) string {
	inTable := false
	for i, line := range strings.Split(text, "\n") {
		if i > 5000 {
			break
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			inTable = t == "[package]" || t == "[project]" || t == "[tool.poetry]"
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !inTable || !ok || strings.TrimSpace(k) != "license" {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "{") {
			for _, part := range strings.Split(strings.Trim(v, "{}"), ",") {
				pk, pv, ok := strings.Cut(part, "=")
				if ok && strings.TrimSpace(pk) == "text" {
					return strings.Trim(strings.TrimSpace(pv), `"'`)
				}
			}
			return ""
		}
		return strings.Trim(v, `"'`)
	}
	return ""
}

// projectLicence is the detection result.
type projectLicence struct {
	ID        string   // registry id or "unknown"
	Evidence  []string // "file: id" lines, file names only
	Conflict  bool     // two sources disagree
	Suggested []string // accepted set to pre-fill (empty when unknown)
}

// detectProjectLicence reads dir's manifests and licence files (see the file header).
func detectProjectLicence(dir string) projectLicence {
	found := map[string]bool{}
	var ev []string
	add := func(file, declared, id string) {
		if id == "" {
			id = "unknown"
		} else {
			found[id] = true
		}
		ev = append(ev, fmt.Sprintf("%s: %s -> %s", file, declared, id))
	}
	if txt, ok := readSmallProjectFile(dir, "package.json"); ok {
		var pj struct {
			License json.RawMessage `json:"license"`
		}
		if json.Unmarshal([]byte(txt), &pj) == nil && len(pj.License) > 0 {
			var s string
			if json.Unmarshal(pj.License, &s) != nil {
				var o struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(pj.License, &o)
				s = o.Type
			}
			if s != "" {
				add("package.json", s, resolveDeclaredLicence(s))
			}
		}
	}
	for _, f := range []string{"Cargo.toml", "pyproject.toml"} {
		if txt, ok := readSmallProjectFile(dir, f); ok {
			if s := tomlLicence(txt); s != "" {
				add(f, s, resolveDeclaredLicence(s))
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for i, e := range entries {
			if i > 50000 {
				break
			}
			name := e.Name()
			for _, want := range projectLicenceFiles {
				if strings.EqualFold(name, want) {
					if txt, ok := readSmallProjectFile(dir, name); ok {
						add(name, "licence text", identifyLicenceText(txt))
					}
				}
			}
		}
	}
	out := projectLicence{ID: "unknown", Evidence: ev}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	switch len(ids) {
	case 0:
	case 1:
		out.ID = ids[0]
		out.Suggested = suggestAcceptedFor(ids[0])
	default:
		out.Conflict = true
	}
	return out
}

// suggestAcceptedFor returns the model licences a project under `project` would normally accept:
// the permissive set, plus the project's own licence when it is not permissive (a GPL project can
// use GPL models; a non-commercial project can use non-commercial models). Use-restricted model
// terms (RAIL, Llama, Gemma, FLUX-dev) are never pre-ticked: the person ticks them knowingly.
// An unknown project licence suggests nothing (fail closed).
func suggestAcceptedFor(project string) []string {
	if project == "" || project == "unknown" {
		return nil
	}
	out := append([]string(nil), permissiveSuggestion...)
	in := func(id string) bool {
		for _, x := range out {
			if x == id {
				return true
			}
		}
		return false
	}
	switch project {
	case "gpl-3.0", "agpl-3.0", "lgpl-3.0", "cc-by-sa-4.0":
		if !in(project) {
			out = append(out, project)
		}
	case "cc-by-nc-4.0", "cc-by-nc-sa-4.0":
		for _, id := range []string{"cc-by-nc-4.0", project} {
			if !in(id) {
				out = append(out, id)
			}
		}
	}
	return out
}
