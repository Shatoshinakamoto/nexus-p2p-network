package gateway

// bench_hf_import_test.go — tests for bench_hf_import.go (NBS-39): published scores of a model come from Hugging Face's
// eval results and from the model card, with the provenance, value rules and citation of `nexus-bench import huggingface`;
// text and links of strangers can't bring control characters or odd addresses into an answer (CWE-150, CWE-601); a
// malformed entry costs only itself; the kept file survives a restart and is refused when it was edited or put under
// another model's name (CWE-345); published scores never enter a job's own score.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var hfImportAt = time.Date(2026, 12, 26, 17, 0, 0, 0, time.UTC)

// hfEval is one entry of evalResults in the form of the live API (checked 2026-12-26).
func hfEval(dataset, task string, value any, more Map) Map {
	e := Map{"filename": ".eval_results/x.yaml", "verified": false, "data": Map{
		"dataset": Map{"id": dataset, "task_id": task}, "value": value, "date": "2026-03-02T10:00:00.000Z",
		"source": Map{"url": "https://huggingface.co/org/good", "name": "Model Card", "user": "someone"}}}
	for k, v := range more {
		if k == "verified" || k == "pullRequest" || k == "filename" || k == "error" {
			e[k] = v
		} else {
			e["data"].(Map)[k] = v
		}
	}
	return e
}

// hfScored is a fake model that has published scores: two eval results and an error rate in its card.
func hfScored(id string) Map {
	m := hfModel(id, false, hfLFS("model-00002-of-00002.safetensors", 3<<20, "b"), hfLFS("model-00001-of-00002.safetensors", 5<<20, "a"))
	m["evalResults"] = []Map{hfEval("TIGER-Lab/MMLU-Pro", "mmlu_pro", 71.25, nil),
		hfEval("Idavidrein/gpqa", "diamond", 0.5, Map{"pullRequest": 7})}
	m["cardData"].(Map)["model-index"] = []Map{{"name": "x", "results": []Map{{
		"dataset": Map{"type": "librispeech_asr", "config": "clean", "split": "test", "name": "LibriSpeech (clean)"},
		"metrics": []Map{{"type": "wer", "value": 3.4}, {"type": "cer", "value": 1.2}}}}}}
	return m
}

func hfPublished(t *testing.T, evals, index any) []benchHFImport {
	t.Helper()
	enc := func(v any) json.RawMessage {
		if s, isText := v.(string); isText {
			return json.RawMessage(s)
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return benchHFPublished("org/good", enc(evals), enc(index), hfImportAt)
}

func TestBenchHFPublished(t *testing.T) {
	const suite, task = "TIGER-Lab/MMLU-Pro", "mmlu_pro"
	for name, c := range map[string]struct {
		evals []Map
		want  string // value, provenance and date; "" = nothing
	}{
		"a percentage":              {[]Map{hfEval(suite, task, 71.25, nil)}, "712500 I2 2026-03-02"},
		"a share of one":            {[]Map{hfEval(suite, task, 0.7125, nil)}, "712500 I2 2026-03-02"},
		"all of it":                 {[]Map{hfEval(suite, task, 100, nil)}, "1000000 I2 2026-03-02"},
		"above 100":                 {[]Map{hfEval(suite, task, 100.5, nil)}, ""},
		"negative":                  {[]Map{hfEval(suite, task, -1, nil)}, ""},
		"text":                      {[]Map{hfEval(suite, task, "71.25", nil)}, ""},
		"none":                      {[]Map{hfEval(suite, task, nil, nil)}, ""},
		"another task":              {[]Map{hfEval(suite, "overall", 71.25, nil)}, ""},
		"another data set":          {[]Map{hfEval("someone/MMLU-Pro", task, 71.25, nil)}, ""},
		"run by Hugging Face":       {[]Map{hfEval(suite, task, 70, Map{"verified": true})}, "700000 I1 2026-03-02"},
		"open pull request":         {[]Map{hfEval(suite, task, 70, Map{"pullRequest": 4, "verified": true})}, "700000 I3 2026-03-02"},
		"no date":                   {[]Map{hfEval(suite, task, 70, Map{"date": nil})}, "700000 I2 -"},
		"odd date":                  {[]Map{hfEval(suite, task, 70, Map{"date": "last Tuesday"})}, "700000 I2 -"},
		"an entry with an error":    {[]Map{{"filename": ".eval_results/x.yaml", "error": "bad file"}, hfEval(suite, task, 70, nil)}, "700000 I2 2026-03-02"},
		"a malformed entry":         {[]Map{{"filename": 5}, {"data": "x"}, hfEval(suite, task, 70, nil)}, "700000 I2 2026-03-02"},
		"better provenance first":   {[]Map{hfEval(suite, task, 70, Map{"verified": true}), hfEval(suite, task, 80, Map{"date": "2026-11-11"})}, "700000 I1 2026-03-02"},
		"better provenance second":  {[]Map{hfEval(suite, task, 80, Map{"date": "2026-11-11"}), hfEval(suite, task, 70, Map{"verified": true})}, "700000 I1 2026-03-02"},
		"newer second":              {[]Map{hfEval(suite, task, 70, nil), hfEval(suite, task, 80, Map{"date": "2026-11-11"})}, "800000 I2 2026-11-11"},
		"older second":              {[]Map{hfEval(suite, task, 80, Map{"date": "2026-11-11"}), hfEval(suite, task, 70, nil)}, "800000 I2 2026-11-11"},
		"a date counts more":        {[]Map{hfEval(suite, task, 80, Map{"date": nil}), hfEval(suite, task, 70, nil)}, "700000 I2 2026-03-02"},
		"equal date: the first one": {[]Map{hfEval(suite, task, 80, nil), hfEval(suite, task, 70, nil)}, "800000 I2 2026-03-02"},
	} {
		got := ""
		for _, m := range hfPublished(t, c.evals, nil) {
			date := "-"
			if m.Source.Published != nil {
				date = *m.Source.Published
			}
			got += fmt.Sprintf("%d %s %s", m.ValueMicro, m.Provenance, date)
			if m.Benchmark != "mmlu-pro" || m.Version != "1" || m.LowerBetter || m.Label != benchHFLabel[m.Provenance] {
				t.Errorf("%s: %+v", name, m)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// Whatever else stands where a list is expected gives no scores and no error.
	for _, odd := range []string{"", "null", "{}", `"x"`, "[1,2]", "[[]]", "[", `[{"results":5}]`, `[{"results":[{"metrics":[7]}]}]`} {
		if got := hfPublished(t, odd, odd); len(got) != 0 || got == nil {
			t.Errorf("%q: %v", odd, got)
		}
	}
}

func TestBenchHFPublishedCard(t *testing.T) {
	card := func(value any, more Map) any {
		metric := Map{"type": "wer", "value": value}
		for k, v := range more {
			metric[k] = v
		}
		return []Map{{"results": []Map{{"dataset": Map{"type": "librispeech_asr", "config": "clean", "split": "test",
			"name": "LibriSpeech\u202e (clean)"}, "metrics": []Map{metric}}}}}
	}
	for name, c := range map[string]struct {
		card any
		want string
	}{
		"percent":                {card(3.4, nil), "34000 I2"},
		"percent as text":        {card(" 3.4 ", nil), "34000 I2"},
		"verified":               {card(3.4, Map{"verified": true}), "34000 I1"},
		"share or percent?":      {card(0.034, nil), ""},
		"exactly one":            {card(1, nil), ""},
		"above 100":              {card(340, nil), ""},
		"no number":              {card("n/a", nil), ""},
		"not a number":           {card("NaN", nil), ""},
		"a list":                 {card([]int{3}, nil), ""},
		"another kind of metric": {card(3.4, Map{"type": "cer"}), ""},
		"a list as kind":         {card(3.4, Map{"type": []string{"wer"}}), ""},
	} {
		got := ""
		for _, m := range hfPublished(t, nil, c.card) {
			got += fmt.Sprintf("%d %s", m.ValueMicro, m.Provenance)
			if m.Benchmark != "librispeech-clean-wer" || !m.LowerBetter || m.Source.Published != nil ||
				m.Source.Locator != "README.md model-index mi:librispeech_asr|clean|test|wer (LibriSpeech (clean))" {
				t.Errorf("%s: %+v", name, m)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A card of thousands of entries is read up to a limit.
	metrics := make([]Map, benchHFMaxCard+1)
	for i := range metrics {
		metrics[i] = Map{"type": "cer", "value": 3.4}
	}
	metrics[benchHFMaxCard] = Map{"type": "wer", "value": 3.4}
	long := func(m []Map) any {
		return []Map{{"results": []Map{{"dataset": Map{"type": "librispeech_asr", "config": "clean", "split": "test"}, "metrics": m}}}}
	}
	if got := hfPublished(t, nil, long(metrics)); len(got) != 0 {
		t.Fatalf("read past the limit: %v", got)
	}
	if got := hfPublished(t, nil, long(metrics[1:])); len(got) != 1 {
		t.Fatalf("within the limit: %v", got)
	}
}

// The texts around a score are written by strangers.
func TestBenchHFPublishedTexts(t *testing.T) {
	one := func(more Map) benchHFImport {
		t.Helper()
		got := hfPublished(t, []Map{hfEval("cais/hle", "hle", 31.5, more)}, nil)
		if len(got) != 1 {
			t.Fatalf("%v: %v", more, got)
		}
		return got[0]
	}
	m := one(nil)
	if want := `Model Card (user someone), "org/good: .eval_results/x.yaml", published 2026-03-02, retrieved 2026-12-26, ` +
		`https://huggingface.co/org/good (quote-with-citation; imported, self-reported)`; m.Citation != want {
		t.Fatalf("citation:\n%s\nwant\n%s", m.Citation, want)
	}
	if m.Source.Locator != ".eval_results/x.yaml cais/hle#hle" || m.Source.Retrieved != "2026-12-26T17:00:00Z" {
		t.Fatalf("source: %+v", m.Source)
	}
	if m := one(Map{"pullRequest": 12}); !strings.HasSuffix(m.Source.Locator, ", open pull request #12") {
		t.Fatalf("locator: %q", m.Source.Locator)
	}
	hostile := "a\x1b[31mb\u202ec\u0000\n\n d\u200b" + strings.Repeat("x", 500)
	m = one(Map{"notes": hostile, "source": Map{"url": "https://huggingface.co/x", "name": hostile, "user": hostile}})
	if !strings.HasPrefix(m.Notes, "a[31mbc dxxx") || len(m.Notes) != 300 || !strings.HasPrefix(m.Source.Publisher, "a[31mbc dxxx") ||
		len(m.Source.Publisher) != 80+len(" (user )")+40 {
		t.Fatalf("texts: %q / %q", m.Notes, m.Source.Publisher)
	}
	for url, kept := range map[string]bool{
		"https://example.org/paper?x=1#y": true, "https://a.b": true, "http://example.org/": false, "https://localhost/": false,
		"https://user@example.org/": false, "https://example.org:8443/": false, "javascript:alert(1)": false, "": false,
		"https://example.org/\u202egnp": false, "https://example.org/a b": false, "https://example.org/" + strings.Repeat("a", 400): false,
	} {
		m := one(Map{"source": Map{"url": url, "name": "Paper"}})
		want := "https://huggingface.co/org/good/blob/main/.eval_results/x.yaml"
		if kept {
			want = url
		}
		if m.Source.URL != want || m.Source.Publisher != "Paper" {
			t.Errorf("%q: %+v", url, m.Source)
		}
	}
	for _, file := range []string{"", "x.yaml", ".eval_results/../../secret", ".eval_results/a b.yaml", ".eval_results/" + strings.Repeat("a", 141)} {
		if m := one(Map{"filename": file, "source": nil}); m.Source.URL != "https://huggingface.co/org/good" ||
			m.Source.Title != "org/good: eval results" || m.Source.Publisher != "Hugging Face model card eval results (org/good)" {
			t.Errorf("%q: %+v", file, m.Source)
		}
	}
}

func TestBenchHFImportsInTheAnswer(t *testing.T) {
	p := newHFPlay(t, 0)
	p.hf.put(hfScored("org/good"))
	dev, prov := p.userKey(-1), p.userKey(-1)
	a := p.ask(dev, Map{"suite": "mmlu-pro"})
	check := func(when string, v Map) {
		t.Helper()
		list, _ := v["imported"].([]any)
		if len(list) != 3 || v["imported_at"] == nil {
			t.Fatalf("%s: %v at %v", when, list, v["imported_at"])
		}
		got := ""
		for _, x := range list {
			m := x.(map[string]any)
			got += fmt.Sprintf("%v %v %v; ", m["benchmark"], m["value_micro"], m["provenance"])
		}
		if got != "gpqa-diamond 500000 I3; librispeech-clean-wer 34000 I2; mmlu-pro 712500 I2; " {
			t.Fatalf("%s: %s", when, got)
		}
	}
	check("at once", a)
	if a["score"] != nil || len(a["results"].([]any)) != 0 {
		t.Fatalf("a published score became a result: %v", a)
	}
	restartBench(p.env)
	p.clock()
	hits := p.hf.hits.Load()
	check("after a restart", p.look(dev, a))
	if p.hf.hits.Load() != hits {
		t.Fatal("asked Hugging Face again")
	}
	// The network's own result stands beside them.
	rec := hfRecord(t, a["model_cid"].(string), "mmlu-pro", 1, honest)
	if r := p.call("POST", "/v1/bench/leases/submit", prov, leaseBody(benchClaim(t, p.env, prov), hfUpload(rec))); r.status != 200 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	v := p.look(dev, a)
	check("with a result", v)
	if v["score"].(map[string]any)["value_micro"] != float64(600000) {
		t.Fatalf("score: %v", v["score"])
	}

	// SECURITY: the kept file is not trusted by its name.
	dir := p.gw.Cfg.Fabric.BenchResultsDir
	digest := benchHFDigest(a["model_cid"].(string))
	path := filepath.Join(dir, benchHFImportFile(digest))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p.hf.put(hfModel("org/plain", false, hfLFS("m.safetensors", 10, "c")))
	b := p.ask(dev, Map{"repo": "org/plain"})
	if len(b["imported"].([]any)) != 0 || b["imported_at"] == nil {
		t.Fatalf("a model without published scores: %v", b)
	}
	gone := func(when string, v Map) {
		t.Helper()
		if len(v["imported"].([]any)) != 0 || v["imported_at"] != nil {
			t.Fatalf("%s: %v at %v", when, v["imported"], v["imported_at"])
		}
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, benchHFImportFile(benchHFDigest(b["model_cid"].(string)))), raw)
	gone("another model's file", p.look(dev, b))
	write(path, []byte(strings.Replace(string(raw), "712500", "999999", 1)))
	gone("an edited file", p.look(dev, a))
	write(path, raw[:40])
	gone("a cut file", p.look(dev, a))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	gone("no file", p.look(dev, a))
	check("asked again", p.ask(dev, Map{"suite": "mmlu-pro"}))
}
