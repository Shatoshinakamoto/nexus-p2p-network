package gateway

// bench_hf_import.go — NBS-39: the published scores that Hugging Face shows for a model, as `imported[]` in the answer of
// the developer API (bench_hf.go). Nobody in the network measured them. Each one therefore says who published it, where
// and when, carries a ready citation, and has a provenance word that is never the one of a network run (nexus-engine
// docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 6: I1 run by an independent party, I2 the publisher's own
// claim, I3 an unmerged proposal).
//
// Inputs / trust boundary: `evalResults` and the model card's `model-index` in the one answer that huggingface.co gives to
// a lookup (UNTRUSTED text written by strangers), and the file in which this gateway keeps the result.
// Output: benchHFImports for the JSON answer. No score here ever enters a job's own `score`.
//
// The rules are those of `nexus-bench import huggingface` (nexus-engine crates/nexus-bench/src/importers.rs): only
// benchmarks on a reviewed list, percent against fraction decided the same way, per benchmark the most trusted and then
// the newest entry. A developer reads the same number here as in the model hub.
//
// Security controls: every entry is decoded by itself, so a malformed one is left out instead of failing the lookup
// (CWE-20); names of benchmarks come from the list, never from the source; texts lose control, format and other invisible
// characters and are cut (CWE-150, CWE-1007); links are https to a plain host name and are never fetched (CWE-918); the
// stored file is signed with the queue key, because its name says nothing about its content (CWE-345, NIST SI-7).
//
// Dependencies: Go standard library.

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	benchHFImportDomain = "NEXUS-BENCH-HF-IMPORTS-v1\x00" // what the stored file's signature covers, before its bytes
	benchHFMaxImport    = 256 << 10                       // stored file, 12 entries of a few hundred bytes (CWE-400)
	benchHFMaxCard      = 5_000                           // model-index entries read from one card (CWE-400)
)

// benchHFNames maps the names of benchmarks on Hugging Face to NEXUS benchmark ids of version 1, all of them shares of
// one. Copied from nexus-engine crates/nexus-bench/data/source-map-v1.json, source "huggingface" (2026-12-26). Eval
// results are named `dataset id#task id`, entries of a card's model-index `mi:type|config|split|metric`.
var benchHFNames = map[string]string{
	"Idavidrein/gpqa#diamond":                            "gpqa-diamond",
	"TIGER-Lab/MMLU-Pro#mmlu_pro":                        "mmlu-pro",
	"cais/hle#hle":                                       "hle",
	"SWE-bench/SWE-bench_Verified#swe_bench_%_resolved":  "swe-bench-verified",
	"MathArena/aime_2026#MathArena/aime_2026":            "aime",
	"MathArena/hmmt_feb_2026#MathArena/hmmt_feb_2026":    "hmmt",
	"MMMU/MMMU_Pro#mmmu_pro_vision":                      "mmmu-pro",
	"harborframework/terminal-bench-2.0#terminalbench_2": "terminal-bench",
	"allenai/IFBench_test#prompt_level_loose":            "ifbench",
	"likaixin/ScreenSpot-Pro#overall":                    "screenspot-pro",
	"mi:librispeech_asr|clean|test|wer":                  "librispeech-clean-wer",
	"mi:librispeech_asr|other|test|wer":                  "librispeech-other-wer",
}

var (
	benchHFDateRe     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	benchHFEvalFileRe = regexp.MustCompile(`^\.eval_results/[A-Za-z0-9._/-]{1,140}$`)
	benchHFLinkRe     = regexp.MustCompile(`^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+([/?#]|$)`)
)

// benchHFImport is one published score. The JSON field names are those of docs/files/nexus-bench-api-v1.md.
type benchHFImport struct {
	Benchmark   string          `json:"benchmark"`
	Version     string          `json:"benchmark_version"`
	ValueMicro  int64           `json:"value_micro"`
	LowerBetter bool            `json:"lower_is_better"`
	Provenance  string          `json:"provenance"` // I1 | I2 | I3
	Label       string          `json:"label"`
	Source      benchHFImportOf `json:"source"`
	Notes       string          `json:"notes,omitempty"`
	Citation    string          `json:"citation"`
}

// benchHFImportOf says where a published score comes from.
type benchHFImportOf struct {
	Publisher string  `json:"publisher"`
	Title     string  `json:"title"`
	URL       string  `json:"url"`
	Published *string `json:"published"` // YYYY-MM-DD, null when the source gives no date
	Retrieved string  `json:"retrieved_at"`
	Locator   string  `json:"locator"`
	Licence   string  `json:"licence"`
}

// benchHFImports is what one lookup found, and the stored file.
type benchHFImports struct {
	Model string          `json:"model_cid"`
	At    string          `json:"read_at"`
	Items []benchHFImport `json:"items"`
}

// benchHFLabel is the wording of nexus-bench for a provenance.
var benchHFLabel = map[string]string{"I1": "imported, independent", "I2": "imported, self-reported", "I3": "unverified claim"}

// benchHFClean cuts text from a stranger to limit characters, turns runs of spaces and line ends into one space and drops
// every other character that does not print.
func benchHFClean(s string, limit int) string {
	out, gap := make([]rune, 0, 64), false
	for _, r := range s {
		if len(out) >= limit {
			break
		}
		switch {
		case unicode.IsSpace(r):
			gap = len(out) > 0
		case unicode.IsPrint(r):
			if gap {
				out, gap = append(out, ' '), false
			}
			out = append(out, r)
		}
	}
	return strings.TrimSpace(string(out[:min(len(out), limit)]))
}

// benchHFLink reports whether u may be shown as a source: https, a host name with a dot, no port, no credentials.
func benchHFLink(u string) bool {
	return len(u) <= 400 && benchHFLinkRe.MatchString(u) && !strings.ContainsFunc(u, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	})
}

// benchHFKeep collects entries: per benchmark the most trusted one, then the newest.
type benchHFKeep map[string]benchHFImport

// add takes one entry. value is a share of one; of is the source without retrieval date and licence, which are the same
// for all entries.
func (k benchHFKeep) add(name string, value float64, provenance, at, notes string, of benchHFImportOf) {
	bench := benchHFNames[name]
	if bench == "" {
		return // it could not be compared with anything
	}
	of.Retrieved, of.Licence = at, "quote-with-citation"
	m := benchHFImport{Benchmark: bench, Version: "1", ValueMicro: int64(math.Round(value * 1e6)),
		LowerBetter: strings.HasSuffix(bench, "-wer"), // word error rates
		Provenance:  provenance, Label: benchHFLabel[provenance], Source: of, Notes: notes}
	date := func(x benchHFImport) string {
		if x.Source.Published == nil {
			return ""
		}
		return *x.Source.Published
	}
	if old, has := k[bench]; has && (old.Provenance < provenance || (old.Provenance == provenance && date(old) >= date(m))) {
		return
	}
	published := ""
	if d := date(m); d != "" {
		published = ", published " + d
	}
	m.Citation = of.Publisher + `, "` + of.Title + `"` + published + ", retrieved " + at[:10] + ", " + of.URL + " (" +
		of.Licence + "; " + m.Label + ")"
	k[bench] = m
}

// benchHFNumber reads a JSON number, or a number written as text, as cards have both.
func benchHFNumber(raw json.RawMessage) (float64, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		s = string(raw)
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v, err == nil && !math.IsNaN(v) && !math.IsInf(v, 0)
}

// benchHFPublished reads the published scores of repo from the parts of a lookup's answer that hold them: evals is
// `evalResults`, index the model card's `model-index`. at is the time of the lookup. The result is sorted by benchmark.
//
// Security: both parts are untrusted; whatever does not have the expected form is left out (CWE-20).
func benchHFPublished(repo string, evals, index json.RawMessage, at time.Time) []benchHFImport {
	k, now := benchHFKeep{}, at.UTC().Format("2006-01-02T15:04:05Z")
	k.evals(repo, evals, now)
	k.index(repo, index, now)
	out := make([]benchHFImport, 0, len(k))
	for _, m := range k {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Benchmark < out[j].Benchmark })
	return out
}

// evals reads Hugging Face's eval results: one entry per file in the repo's .eval_results folder, open pull requests
// included.
func (k benchHFKeep) evals(repo string, raw json.RawMessage, now string) {
	var list []json.RawMessage
	_ = json.Unmarshal(raw, &list) // anything else leaves no entries
	for _, one := range list {
		var e struct {
			File     string `json:"filename"`
			Verified bool   `json:"verified"`
			Pull     *int64 `json:"pullRequest"`
			Data     struct {
				Dataset struct {
					ID   string `json:"id"`
					Task string `json:"task_id"`
				} `json:"dataset"`
				Value  *float64 `json:"value"`
				Date   string   `json:"date"`
				Notes  string   `json:"notes"`
				Source struct {
					URL  string `json:"url"`
					Name string `json:"name"`
					User string `json:"user"`
				} `json:"source"`
			} `json:"data"`
		}
		if json.Unmarshal(one, &e) != nil || e.Data.Value == nil {
			continue
		}
		d, value := &e.Data, *e.Data.Value
		if value > 1 {
			value /= 100 // above one it can only be a percentage
		}
		if value < 0 || value > 1 {
			continue
		}
		name, provenance, pull := d.Dataset.ID+"#"+d.Dataset.Task, "I2", ""
		switch {
		case e.Pull != nil:
			provenance, pull = "I3", ", open pull request #"+strconv.FormatInt(*e.Pull, 10)
		case e.Verified:
			provenance = "I1" // Hugging Face ran it on its own machines
		}
		home := "https://huggingface.co/" + repo
		of := benchHFImportOf{Publisher: "Hugging Face model card eval results (" + repo + ")", URL: home}
		of.Title, of.Locator = repo+": eval results", "evalResults "+name+pull
		if benchHFEvalFileRe.MatchString(e.File) && !strings.Contains(e.File, "..") {
			of.Title, of.Locator, of.URL = repo+": "+e.File, e.File+" "+name+pull, home+"/blob/main/"+e.File
		}
		if benchHFLink(d.Source.URL) {
			of.URL = d.Source.URL
		}
		if n := benchHFClean(d.Source.Name, 80); n != "" {
			of.Publisher = n
			if u := benchHFClean(d.Source.User, 40); u != "" {
				of.Publisher += " (user " + u + ")"
			}
		}
		if len(d.Date) >= 10 && benchHFDateRe.MatchString(d.Date[:10]) {
			day := d.Date[:10]
			of.Published = &day
		}
		k.add(name, value, provenance, now, benchHFClean(d.Notes, 300), of)
	}
}

// index reads the results that the model card's own metadata states. Cards write both 3.4 and 0.034 for the same error
// rate, so a value that is not above one says nothing and is left out instead of being wrong by a factor of 100.
func (k benchHFKeep) index(repo string, raw json.RawMessage, now string) {
	type text = json.RawMessage // cards also hold numbers and lists where a name is expected
	var models []json.RawMessage
	_ = json.Unmarshal(raw, &models)
	seen := 0
	for _, one := range models {
		var m struct {
			Results []json.RawMessage `json:"results"`
		}
		if json.Unmarshal(one, &m) != nil {
			continue
		}
		for _, res := range m.Results {
			var r struct {
				Dataset struct {
					Type   text `json:"type"`
					Config text `json:"config"`
					Split  text `json:"split"`
					Name   text `json:"name"`
				} `json:"dataset"`
				Metrics []json.RawMessage `json:"metrics"`
			}
			if json.Unmarshal(res, &r) != nil {
				continue
			}
			for _, metric := range r.Metrics {
				if seen++; seen > benchHFMaxCard {
					return
				}
				var t struct {
					Type     text `json:"type"`
					Value    text `json:"value"`
					Verified any  `json:"verified"`
				}
				if json.Unmarshal(metric, &t) != nil {
					continue
				}
				str := func(v text) string {
					var s string
					_ = json.Unmarshal(v, &s)
					return s
				}
				name := "mi:" + str(r.Dataset.Type) + "|" + str(r.Dataset.Config) + "|" + str(r.Dataset.Split) + "|" + str(t.Type)
				value, isNum := benchHFNumber(t.Value)
				if !isNum || value <= 1 || value > 100 {
					continue
				}
				provenance := "I2"
				if t.Verified == true {
					provenance = "I1"
				}
				k.add(name, value/100, provenance, now, "", benchHFImportOf{
					Publisher: "Hugging Face model card eval results (" + repo + ")", URL: "https://huggingface.co/" + repo,
					Title:   repo + ": model card model-index",
					Locator: "README.md model-index " + name + " (" + benchHFClean(str(r.Dataset.Name), 80) + ")"})
			}
		}
	}
}

// ---- keeping them ----

// benchHFImportFile is the name, without folder and ending, under which the published scores of a model are kept: that of
// its manifest (64 hex, from the signed job line) plus a word.
func benchHFImportFile(digest string) string { return digest + ".imports" }

// putHFImports keeps what a lookup found, for answers after a restart and on other replicas. A failure costs only that.
func (b *benchBook) putHFImports(m *benchHFImports) {
	digest := benchHFDigest(m.Model)
	body, err := json.Marshal(m)
	if err != nil || digest == "" || len(body) > benchHFMaxImport {
		return
	}
	raw := append(ed25519.Sign(b.priv, append([]byte(benchHFImportDomain), body...)), body...)
	if writeFileAtomic(filepath.Join(b.resultsDir, benchHFImportFile(digest)), raw) == nil && b.sh != nil {
		b.sharedPutRecord(benchHFImportFile(digest), raw)
	}
}

// hfImports reads the published scores of a model back, or nil when none are kept here. It needs no lock.
//
// Security: the file's signature must be this queue's own and it must name the model that was asked for, so neither an
// edited file nor one put under another name is shown (CWE-345).
func (b *benchBook) hfImports(model string) *benchHFImports {
	digest := benchHFDigest(model)
	if digest == "" || b.resultsDir == "" {
		return nil
	}
	open := func(raw []byte) *benchHFImports {
		var m benchHFImports
		if len(raw) <= ed25519.SignatureSize || len(raw) > ed25519.SignatureSize+benchHFMaxImport ||
			!ed25519.Verify(b.pub, append([]byte(benchHFImportDomain), raw[ed25519.SignatureSize:]...), raw[:ed25519.SignatureSize]) ||
			json.Unmarshal(raw[ed25519.SignatureSize:], &m) != nil || m.Model != model || m.Items == nil {
			return nil
		}
		return &m
	}
	raw, err := os.ReadFile(filepath.Join(b.resultsDir, benchHFImportFile(digest))) // SECURITY: name = hash (CWE-22)
	if err == nil {
		if m := open(raw); m != nil {
			return m
		}
	}
	if b.sh != nil {
		return open(b.sharedGetRecord(benchHFImportFile(digest)))
	}
	return nil
}
