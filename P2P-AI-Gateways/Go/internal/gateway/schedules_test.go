// schedules_test.go -- tests of scheduled prompts (ADR-059 SF1): settings fail closed, prompts and answers are
// sealed and bound to key, schedule and field, a wrong key stops start-up, routes check the owner, caps hold,
// runs re-check the key, retry once, never burst after downtime, and the admin view carries no text.
//
// Security: CWE-20, CWE-311/312, CWE-354, CWE-532, CWE-613, CWE-636, CWE-639, CWE-770; NIST AC-2, AC-3, SC-28.
package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScheduleConfig(t *testing.T) {
	good := func() *Config {
		return &Config{Schedules: "on", ScheduleKeyFile: "/k", ScheduleMaxPerKey: 20, ScheduleTokensPerDay: 200000}
	}
	c := good()
	if err := validScheduleConfig(c); err != nil || c.Schedules != "all" {
		t.Fatalf("good config: %v %q", err, c.Schedules)
	}
	off := &Config{ScheduleMaxPerKey: 20, ScheduleTokensPerDay: 200000}
	if err := validScheduleConfig(off); err != nil || off.Schedules != "off" {
		t.Fatalf("off: %v", err)
	}
	bad := []func(c *Config){
		func(c *Config) { c.Schedules = "yes" },
		func(c *Config) { c.ScheduleKeyFile = "" },
		func(c *Config) { c.RedisURL = "redis://r:6379" },
		func(c *Config) { c.ScheduleMaxPerKey = 0 },
		func(c *Config) { c.ScheduleTokensPerDay = 10 },
		func(c *Config) { c.Schedules, c.ScheduleAuto = "off", true },
		func(c *Config) { c.FeedbackComments = true },
		func(c *Config) { c.Feedback, c.FeedbackReputation = true, true }, // needs REPUTATION
		func(c *Config) { c.Feedback, c.RedisURL = true, "redis://r:6379" },
	}
	for i, f := range bad {
		c := good()
		f(c)
		if err := validScheduleConfig(c); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	c = good()
	c.ScheduleKeyFile, c.SchedulePlain = "", true
	if err := validScheduleConfig(c); err != nil {
		t.Errorf("plain storage without a key file refused: %v", err)
	}
}

// scheduleEnv is a gateway with schedules on, a sealed store and a mock node serving model "m".
func scheduleEnv(t *testing.T, mod func(*Config)) (*env, string) {
	t.Helper()
	keyFile := writeTemp(t, "schedule.key", []byte(strings.Repeat("ab", 32)+"\n"))
	e := setup(t, func(c *Config) {
		c.Schedules, c.ScheduleKeyFile = "on", keyFile
		if mod != nil {
			mod(c)
		}
	})
	if e.gw.scheds == nil {
		t.Fatalf("schedules not started: %v", e.gw.initErr)
	}
	return e, keyFile
}

func createSchedule(t *testing.T, e *env, key string, extra Map) Map {
	t.Helper()
	body := Map{"title": "Morning", "prompt": "Summarize the secret plan Q7", "model": "m",
		"repeat": Map{"kind": "daily", "at": "08:00", "tz": "Europe/Paris"}}
	for k, v := range extra {
		body[k] = v
	}
	r := e.call("POST", "/v1/schedules", key, body)
	if r.status != 200 {
		t.Fatalf("create: %d %s", r.status, r.text)
	}
	return r.json
}

// waitIdle waits until no scheduled run is in flight.
func waitIdle(t *testing.T, s *scheduleStore) {
	t.Helper()
	for i := 0; i < 500; i++ {
		s.mu.Lock()
		n := s.running
		s.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scheduled runs did not finish")
}

func TestScheduleSealedStore(t *testing.T) {
	e, keyFile := scheduleEnv(t, nil)
	user := e.userKey(-1)
	sc := createSchedule(t, e, user, nil)
	if sc["prompt"] != "Summarize the secret plan Q7" || sc["storage"] != "sealed" || sc["state"] != "active" || sc["trust"] != "trusted" {
		t.Fatalf("view: %v", sc)
	}
	dir := filepath.Join(e.gw.Cfg.WorkspaceDir, "schedules")
	files, _ := filepath.Glob(filepath.Join(dir, "k-*.json"))
	if len(files) != 1 {
		t.Fatalf("files: %v", files)
	}
	raw, _ := os.ReadFile(files[0])
	if strings.Contains(string(raw), "secret plan") || strings.Contains(string(raw), "Morning") {
		t.Fatal("prompt or title stored in the clear")
	}
	if st, _ := os.Stat(files[0]); !isWindows() && st.Mode().Perm() != 0o600 { // no Unix mode bits on Windows
		t.Fatalf("file mode %v", st.Mode().Perm())
	}
	// The same key opens it again.
	if _, err := newScheduleStore(e.gw, dir, e.gw.scheds.aead); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	// SECURITY: another key file stops start-up instead of losing or overwriting the data (CWE-636).
	other := writeTemp(t, "other.key", []byte(strings.Repeat("cd", 32)))
	e.gw.Cfg.ScheduleKeyFile = other
	saved := e.gw.scheds
	e.gw.scheds = nil
	if err := e.gw.initSchedules(); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("wrong key accepted: %v", err)
	}
	e.gw.scheds, e.gw.Cfg.ScheduleKeyFile = saved, keyFile
	// A sealed text moved to another schedule does not open (additional data binds it, CWE-354).
	s := e.gw.scheds
	s.mu.Lock()
	a := s.byID[sc["id"].(string)]
	b := &schedule{ID: "sch_" + strings.Repeat("0", 32), KeyID: a.KeyID, Sealed: a.Sealed}
	_, err := s.text(b)
	s.mu.Unlock()
	if err == nil {
		t.Fatal("a sealed text opened under another schedule id")
	}
}

func TestSchedulePlainStore(t *testing.T) {
	e := setup(t, func(c *Config) { c.Schedules, c.SchedulePlain = "on", true })
	user := e.userKey(-1)
	sc := createSchedule(t, e, user, nil)
	if sc["storage"] != "plain" {
		t.Fatalf("storage: %v", sc["storage"])
	}
	files, _ := filepath.Glob(filepath.Join(e.gw.Cfg.WorkspaceDir, "schedules", "k-*.json"))
	raw, _ := os.ReadFile(files[0])
	if !strings.Contains(string(raw), "secret plan") {
		t.Fatal("plain storage should hold the prompt as text")
	}
}

func TestScheduleRoutes(t *testing.T) {
	off := setup(t, nil)
	if r := off.call("GET", "/v1/schedules", off.userKey(-1), nil); r.status != 404 {
		t.Fatalf("schedules off: %d", r.status)
	}
	e, _ := scheduleEnv(t, func(c *Config) { c.ScheduleMaxPerKey = 2 })
	user, other := e.userKey(-1), e.userKey(-1)
	if r := e.call("GET", "/v1/schedules", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	bad := []Map{
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "extra": 1},
		{"prompt": "", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}},
		{"prompt": "x", "model": "bad model!", "repeat": Map{"kind": "daily", "at": "08:00"}},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "cron", "cron": "* * * * *"}},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "trust": "public"},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "max_tokens": float64(5000)},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "kind": "shell"},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "kind": "plan"}, // no project
		{"prompt": strings.Repeat("x", 17<<10), "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}},
		{"prompt": "x", "title": "two\nlines", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}},
		{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}, "state": "paused"},
	}
	for i, b := range bad {
		if r := e.call("POST", "/v1/schedules", user, b); r.status != 400 {
			t.Errorf("bad body %d: %d %s", i, r.status, r.text)
		}
	}
	// Auto needs the operator switch; with it off the answer says so.
	if r := e.call("POST", "/v1/schedules", user, Map{"prompt": "x", "model": "m", "kind": "auto", "project_id": "p1",
		"repeat": Map{"kind": "daily", "at": "08:00"}}); r.status == 200 {
		t.Fatalf("auto without GATEWAY_SCHEDULE_AUTO: %d", r.status)
	}
	sc := createSchedule(t, e, user, nil)
	id := sc["id"].(string)
	createSchedule(t, e, user, nil)
	if r := e.call("POST", "/v1/schedules", user, Map{"prompt": "x", "model": "m", "repeat": Map{"kind": "daily", "at": "08:00"}}); r.status != 429 {
		t.Fatalf("per-key cap: %d", r.status)
	}
	// SECURITY: another key's schedule is not found (CWE-639).
	for _, c := range [][2]string{{"GET", ""}, {"PATCH", ""}, {"DELETE", ""}, {"POST", "/run"}, {"GET", "/results"}} {
		if r := e.call(c[0], "/v1/schedules/"+id+c[1], other, Map{"state": "paused"}); r.status != 404 {
			t.Errorf("%s %s by another key: %d", c[0], c[1], r.status)
		}
	}
	if r := e.call("GET", "/v1/schedules", other, nil); len(r.json["data"].([]any)) != 0 {
		t.Fatalf("other key lists: %s", r.text)
	}
	r := e.call("PATCH", "/v1/schedules/"+id, user, Map{"state": "paused", "prompt": "New prompt"})
	if r.status != 200 || r.json["state"] != "paused" || r.json["prompt"] != "New prompt" {
		t.Fatalf("patch: %d %s", r.status, r.text)
	}
	if r := e.call("PATCH", "/v1/schedules/"+id, user, Map{"kind": "auto"}); r.status != 400 {
		t.Fatalf("kind is not changeable: %d", r.status)
	}
	r = e.call("PATCH", "/v1/schedules/"+id, user, Map{"state": "active"})
	if r.status != 200 || r.json["state"] != "active" || r.json["paused_reason"] != nil {
		t.Fatalf("resume: %d %s", r.status, r.text)
	}
	// Admin view: counts only.
	st := e.call("GET", "/v1/admin/schedules/stats", adminKey, nil)
	if st.status != 200 || strings.Contains(st.text, "prompt") || strings.Contains(st.text, "New prompt") || strings.Contains(st.text, "key_") {
		t.Fatalf("stats: %d %s", st.status, st.text)
	}
	if r := e.call("GET", "/v1/admin/schedules/stats", user, nil); r.status != 401 && r.status != 403 {
		t.Fatalf("stats by a user key: %d", r.status)
	}
	if r := e.call("DELETE", "/v1/schedules/"+id, user, nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e.call("GET", "/v1/schedules/"+id, user, nil); r.status != 404 {
		t.Fatalf("after delete: %d", r.status)
	}
	audit := 0
	for _, ev := range e.gw.audit.view(50) {
		if strings.HasPrefix(ev.Path, "/v1/schedules/sch_") {
			audit++
		}
	}
	if audit != 3 { // two creates, one delete
		t.Fatalf("audit events: %d", audit)
	}
}

func TestScheduleRunsAnswerIntoInbox(t *testing.T) {
	e, _ := scheduleEnv(t, func(c *Config) { c.Feedback = true })
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	sc := createSchedule(t, e, user, Map{"instructions": "Be brief."})
	id := sc["id"].(string)
	s := e.gw.scheds
	// Make it due long ago: one run, marked late, and the next run in the future (no burst).
	s.mu.Lock()
	s.byID[id].NextRun = time.Now().Add(-3 * 24 * time.Hour).Unix()
	s.mu.Unlock()
	s.due()
	waitIdle(t, s)
	r := e.call("GET", "/v1/schedules/"+id+"/results", user, nil)
	data, _ := r.json["data"].([]any)
	if r.status != 200 || len(data) != 1 {
		t.Fatalf("results: %d %s", r.status, r.text)
	}
	res := data[0].(Map)
	if res["status"] != "late" || !strings.Contains(res["text"].(string), "mock:Summarize the secret plan Q7") || res["job_id"] == nil {
		t.Fatalf("result: %v", res)
	}
	s.mu.Lock()
	next, runs := s.byID[id].NextRun, s.byID[id].Runs
	raw, _ := os.ReadFile(s.keyFile(s.byID[id].KeyID))
	s.mu.Unlock()
	if next <= time.Now().Unix() || runs != 1 {
		t.Fatalf("next run %d, runs %d", next, runs)
	}
	if strings.Contains(string(raw), "mock:") {
		t.Fatal("answer stored in the clear")
	}
	// The answer's job can be rated by its owner (feedback.go).
	if r := e.call("POST", "/v1/feedback", user, Map{"job": res["job_id"], "rating": "up"}); r.status != 200 {
		t.Fatalf("rate scheduled answer: %d %s", r.status, r.text)
	}
	// Run now works once, then waits 10 minutes.
	if r := e.call("POST", "/v1/schedules/"+id+"/run", user, nil); r.status != 200 {
		t.Fatalf("run now: %d %s", r.status, r.text)
	}
	waitIdle(t, s)
	if r := e.call("POST", "/v1/schedules/"+id+"/run", user, nil); r.status != 429 {
		t.Fatalf("second run now: %d", r.status)
	}
	r = e.call("GET", "/v1/schedules/"+id+"/results?limit=1", user, nil)
	rid := r.json["data"].([]any)[0].(Map)["id"].(string)
	if r.json["total"] != float64(2) {
		t.Fatalf("total: %s", r.text)
	}
	if r := e.call("DELETE", "/v1/schedules/"+id+"/results/"+rid, user, nil); r.status != 200 {
		t.Fatalf("delete answer: %d", r.status)
	}
	if r := e.call("GET", "/v1/schedules/"+id+"/results", user, nil); r.json["total"] != float64(1) {
		t.Fatalf("after delete: %s", r.text)
	}
}

func TestScheduleRunChecks(t *testing.T) {
	e, _ := scheduleEnv(t, nil)
	k, secret, _ := e.gw.Keys.Create("u", "user", nil, nil)
	sc := createSchedule(t, e, secret, nil)
	id := sc["id"].(string)
	s := e.gw.scheds
	calls := 0
	fail := "no_nodes"
	s.run = func(ctx context.Context, sc *schedule, key *APIKey, text *scheduleText) scheduleOutcome {
		calls++
		if text.Prompt != "Summarize the secret plan Q7" {
			t.Errorf("text: %q", text.Prompt)
		}
		return scheduleOutcome{failed: fail, tokens: 10}
	}
	due := func() {
		s.mu.Lock()
		s.byID[id].NextRun = time.Now().Add(-time.Second).Unix()
		s.mu.Unlock()
		s.due()
		waitIdle(t, s)
	}
	// A failure is retried once after 5 minutes; only the second failure reaches the inbox.
	due()
	s.mu.Lock()
	sc1 := *s.byID[id]
	s.mu.Unlock()
	if !sc1.Retrying || len(sc1.Results) != 0 || sc1.NextRun-time.Now().Unix() < 290 {
		t.Fatalf("after the first failure: retrying=%v results=%d next in %ds", sc1.Retrying, len(sc1.Results), sc1.NextRun-time.Now().Unix())
	}
	due()
	s.mu.Lock()
	sc2 := *s.byID[id]
	s.mu.Unlock()
	if sc2.Retrying || len(sc2.Results) != 1 || sc2.Results[0].Status != "failed" || sc2.Results[0].Reason != "no_nodes" {
		t.Fatalf("after the retry: %+v", sc2.Results)
	}
	// The daily token cap skips runs without calling the model.
	e.gw.Cfg.ScheduleTokensPerDay = 25 // 20 used: one more run (30), then skipped
	fail = ""
	due()
	due()
	s.mu.Lock()
	last := s.byID[id].Results[len(s.byID[id].Results)-1]
	s.mu.Unlock()
	if last.Status != "skipped" || last.Reason != "daily_tokens" || calls != 3 {
		t.Fatalf("daily cap: %+v calls=%d", last, calls)
	}
	// The kill switch stops every run.
	if r := e.call("POST", "/v1/admin/schedules/pause-all", adminKey, nil); r.status != 200 || r.json["paused_all"] != true {
		t.Fatalf("pause-all: %d %s", r.status, r.text)
	}
	due()
	if calls != 3 {
		t.Fatal("a schedule ran while every schedule was paused")
	}
	e.call("POST", "/v1/admin/schedules/pause-all", adminKey, Map{"paused": false})
	// SECURITY: a revoked key pauses its schedules at the next run (NIST AC-2, CWE-613).
	e.gw.Keys.Delete(k.ID)
	due()
	s.mu.Lock()
	state, why := s.byID[id].State, s.byID[id].PausedWhy
	s.mu.Unlock()
	if state != schedulePaused || why != "key_revoked" || calls != 3 {
		t.Fatalf("revoked key: %s %s calls=%d", state, why, calls)
	}
}

func TestScheduleTrustFloor(t *testing.T) {
	e, _ := scheduleEnv(t, nil)
	pub, _, _ := e.gw.Keys.CreateWithTrust("p", "user", nil, nil, "public")
	priv, _, _ := e.gw.Keys.CreateWithTrust("q", "user", nil, nil, "private")
	cases := []struct {
		key   *APIKey
		trust string
		want  Trust
	}{
		{pub, scheduleTrustTrusted, TrustTrusted},
		{pub, scheduleTrustKey, TrustPublic},
		{pub, scheduleTrustAny, TrustPublic},
		{pub, scheduleTrustOwn, TrustPrivate},
		{priv, scheduleTrustAny, TrustPrivate}, // never below the key's own level
		{priv, scheduleTrustTrusted, TrustPrivate},
		{pub, "damaged", TrustPrivate}, // unknown stored value: strictest
	}
	for _, c := range cases {
		if got := e.gw.scheduleNeed(&schedule{Trust: c.trust}, c.key); got != c.want {
			t.Errorf("%s/%s: %v, want %v", c.key.MinTrust, c.trust, got, c.want)
		}
	}
}

func TestScheduleAutoOptIn(t *testing.T) {
	e, _ := scheduleEnv(t, func(c *Config) { c.ScheduleAuto, c.AgentRuns = true, true })
	owner := e.userKey(-1)
	r := e.call("POST", "/v1/projects", owner, Map{"name": "p"})
	pid, _ := r.json["id"].(string)
	if r.status != 200 && r.status != 201 || pid == "" {
		t.Skipf("projects unavailable in this build: %d %s", r.status, r.text)
	}
	body := Map{"prompt": "Tidy the README", "model": "m", "kind": "auto", "project_id": pid, "repeat": Map{"kind": "daily", "at": "08:00"}}
	if r := e.call("POST", "/v1/schedules", owner, body); r.status != 403 || !strings.Contains(r.text, "auto_not_opted_in") {
		t.Fatalf("auto before the opt-in: %d %s", r.status, r.text)
	}
	stranger := e.userKey(-1)
	if r := e.call("PUT", "/v1/schedules/projects/"+pid+"/auto", stranger, Map{"on": true}); r.status != 404 && r.status != 403 {
		t.Fatalf("stranger opt-in: %d", r.status)
	}
	if r := e.call("PUT", "/v1/schedules/projects/"+pid+"/auto", owner, Map{"on": true, "x": 1}); r.status != 400 {
		t.Fatalf("bad opt-in body: %d", r.status)
	}
	if r := e.call("PUT", "/v1/schedules/projects/"+pid+"/auto", owner, Map{"on": true}); r.status != 200 || r.json["on"] != true {
		t.Fatalf("opt-in: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/schedules", owner, body); r.status != 200 || r.json["kind"] != "auto" {
		t.Fatalf("auto after the opt-in: %d %s", r.status, r.text)
	}
	// Taking the opt-in back pauses the schedule at its next run.
	e.call("PUT", "/v1/schedules/projects/"+pid+"/auto", owner, Map{"on": false})
	s := e.gw.scheds
	ran := false
	s.run = func(context.Context, *schedule, *APIKey, *scheduleText) scheduleOutcome {
		ran = true
		return scheduleOutcome{}
	}
	s.mu.Lock()
	var sc *schedule
	for _, x := range s.byID {
		sc = x
	}
	sc.NextRun = time.Now().Unix() - 1
	s.mu.Unlock()
	s.due()
	waitIdle(t, s)
	s.mu.Lock()
	why := sc.PausedWhy
	s.mu.Unlock()
	if ran || why != "auto_not_opted_in" {
		t.Fatalf("after the opt-out: ran=%v why=%q", ran, why)
	}
}

func TestScheduleToolSets(t *testing.T) {
	e, _ := scheduleEnv(t, nil)
	for _, n := range e.gw.scheduleReadTools() {
		tl := workspaceTools[n.(string)]
		if toolNeedsApproval(tl) || tl.Net || tl.Exec {
			t.Errorf("plan tool %v can write, run code or reach the internet", n)
		}
	}
	for _, n := range e.gw.scheduleWriteTools() {
		tl := workspaceTools[n.(string)]
		if tl.Net || tl.Exec || tl.Kind == toolKindSandbox || tl.Kind == toolKindConnector {
			t.Errorf("auto tool %v runs code or reaches out", n)
		}
	}
}
