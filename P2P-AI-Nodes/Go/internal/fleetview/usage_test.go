package fleetview

// usage_test.go -- the index of sessions and use: the merge rule, limits, what a record may hold, filters and totals.

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

func yes() error { return nil }

func useRecord(day string, k int, n int64) Record {
	return Record{ID: fmt.Sprintf("u-00000001-%s-%016x", strings.ReplaceAll(day, "-", ""), k), N: n, Kind: KindUse, Day: day, Model: "m", Calls: n}
}

func TestMergeIsIdempotentAndOrderFree(t *testing.T) {
	var versions []Record
	for k := range 30 {
		for n := int64(1); n <= 3; n++ {
			versions = append(versions, useRecord(fmt.Sprintf("2026-12-%02d", 1+k%20), k, n))
		}
		twin := useRecord(fmt.Sprintf("2026-12-%02d", 1+k%20), k, 3) // same version number, other content
		twin.TokensIn = 7
		versions = append(versions, twin)
	}
	var want string
	for round := range 50 {
		rand.Shuffle(len(versions), func(i, j int) { versions[i], versions[j] = versions[j], versions[i] })
		var got []Record
		for i := 0; i < len(versions); i += 1 + round%9 {
			got = merge(got, versions[i:min(len(versions), i+1+round%9)])
			got = merge(got, got)
		}
		must(t, checkRecords(got, time.Now()))
		if d := Digest(got); want == "" {
			want = d
		} else if d != want {
			t.Fatal("the result depends on the order")
		}
		if len(got) != 30 || got[0].N != 3 {
			t.Fatalf("%d records, %+v", len(got), got[0])
		}
	}
}

func TestMergeKeepsTheNewestWhenFull(t *testing.T) {
	var a, b []Record
	for k := range MaxRecords {
		a = append(a, useRecord("2026-12-02", k, 1))
		b = append(b, useRecord(fmt.Sprintf("2026-12-%02d", 1+2*(k%2)), MaxRecords+k, 1))
	}
	x, y := merge(merge(nil, a), b), merge(merge(nil, b), a)
	if len(x) != MaxRecords || Digest(x) != Digest(y) || x[0].Day != "2026-12-02" {
		t.Fatalf("%d records from %s", len(x), x[0].Day)
	}
}

func TestRecordsAreStrict(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	good := useRecord("2026-12-26", 1, 2)
	start := now.Unix() - 60
	sess := Record{ID: "s-00000001-20261226-0000000000000001", N: 1, Kind: KindSession, Day: "2026-12-26", Model: "qwen2.5:7b", Started: start, Ended: start + 5, State: "done"}
	must(t, good.check(now))
	must(t, sess.check(now))
	for name, change := range map[string]func(u, s *Record){
		"no version":        func(u, s *Record) { u.N, s.N = 0, -1 },
		"negative":          func(u, s *Record) { u.TokensIn, s.TokensOut = -1, -1 },
		"overflow":          func(u, s *Record) { u.Calls, s.Calls = 1<<62, 1<<62 },
		"id":                func(u, s *Record) { u.ID, s.ID = "x", s.ID+"\n" },
		"id of another day": func(u, s *Record) { u.Day, s.Day = "2026-12-25", "2026-12-25" },
		"no day": func(u, s *Record) {
			u.Day, s.Day = "2026-13-40", "2026-13-40"
			u.ID, s.ID = strings.Replace(u.ID, "20261226", "20261340", 1), strings.Replace(s.ID, "20261226", "20261340", 1)
		},
		"future": func(u, s *Record) {
			u.Day, s.Day = "2027-01-15", "2027-01-15"
			u.ID, s.ID = strings.Replace(u.ID, "20261226", "20270115", 1), strings.Replace(s.ID, "20261226", "20270115", 1)
			s.Started, s.Ended = now.AddDate(0, 0, 20).Unix(), now.AddDate(0, 0, 20).Unix()
		},
		"kind":        func(u, s *Record) { u.Kind, s.Kind = KindSession, KindUse },
		"no kind":     func(u, s *Record) { u.Kind, s.Kind = "", "credit" },
		"model":       func(u, s *Record) { u.Model, s.Model = "/home/anna/m.gguf", "a\x1b[31m" },
		"model empty": func(u, s *Record) { u.Model, s.Model = "", "a\u202eb" },
		"state":       func(u, s *Record) { u.State, s.State = "done", "the prompt was: hello" },
		"ends before": func(u, s *Record) { u.Ended, s.Ended = 1, start-1 },
		"not ended":   func(u, s *Record) { u.Started, s.Ended = 1, 0 },
		"more failed": func(u, s *Record) { u.Failed, s.Failed = 3, 1 },
	} {
		u, s := good, sess
		change(&u, &s)
		if u.check(now) == nil || s.check(now) == nil {
			t.Errorf("%s was taken: %v %v", name, u.check(now), s.check(now))
		}
	}
	if checkRecords([]Record{good, good}, now) == nil || checkRecords([]Record{useRecord("2026-12-26", 2, 1), good}, now) == nil {
		t.Error("a list with a record twice, or out of order, was taken")
	}
	// The strict reader has no field for whose record it is, nor for any text.
	for _, extra := range []string{`"device":"x"`, `"host":"x"`, `"prompt":"x"`, `"path":"x"`} {
		b, _ := json.Marshal(good)
		var r Record
		refusedAs(t, decodeStrict([]byte("{"+extra+","+string(b[1:])), &r), RefusedMalformed)
	}
}

func TestCleanModel(t *testing.T) {
	for _, s := range []string{"qwen2.5:7b", "nexus/llama-3.2-1b", "hf.co/org/Model-GGUF:Q4_K_M"} {
		if CleanModel(s) != s {
			t.Errorf("%q was replaced", s)
		}
	}
	for _, s := range []string{"", "/models/x.gguf", "~/x", `C:\x`, "C:/Users/x", "a/../b", "file:///x", "a b", "a\n", strings.Repeat("a", 129), "ü"} {
		if CleanModel(s) != OtherModel {
			t.Errorf("%q was kept", s)
		}
	}
}

func TestOwnUse(t *testing.T) {
	m := newMachine(t)
	must(t, m.us.Add(nil, nil))
	if e, _ := os.ReadDir(m.dir); len(e) != 0 {
		t.Fatal("nothing to add made a file")
	}
	m.didUse("a", 1, 10, 20)
	m.didUse("a", 2, 1, 2)
	m.didUse("/home/anna/secret.gguf", 1, 0, -5)
	start := time.Now().Unix()
	s := Session{Key: "fg_secretgrant", Model: "a", State: StateRunning, Started: start}
	must(t, m.us.Add(nil, []Session{s}))
	s.State, s.Ended, s.Calls, s.TokensIn = "done", start+9, 4, 100
	must(t, m.us.Add(nil, []Session{s}))
	own := m.own()
	if len(own) != 3 {
		t.Fatalf("%+v", own)
	}
	b, err := os.ReadFile(m.us.file.path)
	must(t, err)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "anna") {
		t.Errorf("the index holds a path or a grant: %s", b)
	}
	rep := m2report(own)
	if rep.Total != (Amount{Calls: 4, TokensIn: 11, TokensOut: 22}) || len(rep.Models) != 2 || rep.SessionCount != 1 || rep.Sessions[0].N != 2 || rep.Sessions[0].Calls != 4 {
		t.Errorf("%+v", rep)
	}
	refusedAs(t, m.us.Add([]Use{{Day: "yesterday", Model: "a", Calls: 1}}, nil), RefusedMalformed)
	if Digest(m.own()) != Digest(own) {
		t.Error("a refused entry changed the index")
	}
}

// m2report is a report for a machine that is alone in its fleet.
func m2report(own []Record) *Report {
	l := fleet.New()
	rep := NewReport(own, nil, l, strings.Repeat("a", 64), Filter{}, time.Now())
	// Not a member of an empty log: the numbers are in NotMembers then. Shown as total for the test.
	rep.Total = rep.NotMembers
	models := map[string]bool{}
	for _, r := range own {
		if r.Kind == KindUse && !models[r.Model] {
			models[r.Model] = true
			rep.Models = append(rep.Models, Named{Name: r.Model})
		}
	}
	return rep
}

func TestReportFiltersAndRemovedMachines(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	day := func(d string, k int, model string, calls int64) Record {
		r := useRecord(d, k, 1)
		r.Model, r.Calls, r.TokensIn, r.TokensOut = model, calls, calls*10, calls*100
		return r
	}
	a.didUse("m", 1, 10, 100)
	must(t, a.us.Merge(b.pub, []Record{day("2026-12-01", 1, "m", 2), day("2026-12-02", 2, "n", 4)}, yes))
	old := time.Now().Add(-20 * time.Hour)
	lost := Record{ID: "s-00000001-" + old.UTC().Format("20060102") + "-0000000000000001", N: 1, Kind: KindSession, Day: old.UTC().Format(dayForm), Model: "m", Started: old.Unix(), State: StateRunning}
	must(t, a.us.Merge(c.pub, []Record{day("2026-12-02", 1, "m", 8), lost}, yes))
	if _, err := a.us.Of(b.pub); err != nil {
		t.Fatal(err)
	}

	rep := a.report(Filter{})
	if rep.Total.Calls != 15 || rep.NotMembers.Calls != 0 || len(rep.Machines) != 3 || !rep.Machines[0].Self || rep.Machines[0].Label != "home" || rep.Sessions[0].State != StateLost {
		t.Fatalf("%+v", rep)
	}
	for name, x := range map[string]struct {
		f    Filter
		want int64
	}{
		"label":        {Filter{Label: "work", HaveLabel: true}, 14},
		"no label":     {Filter{HaveLabel: true}, 0},
		"one day":      {Filter{From: "2026-12-02", To: "2026-12-02"}, 12},
		"from":         {Filter{From: "2026-12-01", To: "2026-12-01"}, 2},
		"model":        {Filter{Model: "n"}, 4},
		"model, label": {Filter{Model: "m", Label: "work", HaveLabel: true}, 10},
	} {
		if got := a.report(x.f).Total.Calls; got != x.want {
			t.Errorf("%s: %d calls, want %d", name, got, x.want)
		}
	}

	// Removed: listed and marked, not in the totals, not found by its old label.
	a.op(fleet.KindRemove, c.pub, "", b)
	rep = a.report(Filter{})
	i := slices.IndexFunc(rep.Machines, func(m Machine) bool { return m.Device == c.pub })
	if rep.Total.Calls != 7 || rep.NotMembers.Calls != 8 || rep.Machines[i].Standing != StandingRemoved || rep.Machines[i].Label != "" {
		t.Errorf("after the removal: %+v", rep)
	}
	if got := a.report(Filter{Label: "work", HaveLabel: true}); got.Total.Calls != 6 || len(got.Machines) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestIndexLimits(t *testing.T) {
	m := newMachine(t)
	many := make([]Record, MaxRecords+1)
	for i := range many {
		many[i] = useRecord("2026-12-01", i, 1)
	}
	dev := func(i int) string { return fmt.Sprintf("%064x", i) }
	refusedAs(t, m.us.Merge(dev(1), many, yes), RefusedTooLarge)
	if m.us.Merge("nobody", many[:1], yes) == nil || m.us.Merge(dev(1), many[:1], nil) == nil {
		t.Fatal("merged without a proven device or a membership check")
	}
	refusedAs(t, m.us.Merge(dev(1), many[:1], func() error { return refuse(RefusedRemoved, "") }), RefusedRemoved)
	if !m.us.file.missing() {
		t.Fatal("something was written")
	}
	for i := range MaxDevices {
		must(t, m.us.Merge(dev(i), many[:1], yes))
	}
	refusedAs(t, m.us.Merge(dev(MaxDevices), many[:1], yes), RefusedTooLarge)
	for _, text := range []string{"{", `{"schema":"nexus-fleet-usage/2","book":"00000001","own":[],"from":[]}`, `{"schema":"nexus-fleet-usage/1","book":"x","own":[],"from":[]}`,
		`{"schema":"nexus-fleet-usage/1","book":"00000001","own":[],"from":[{"device":"x","synced":0,"records":[]}]}`} {
		must(t, os.WriteFile(m.us.file.path, []byte(text), 0o600))
		refusedAs(t, m.us.Add([]Use{{Day: today(), Model: "a", Calls: 1}}, nil), RefusedFailed)
	}
}
