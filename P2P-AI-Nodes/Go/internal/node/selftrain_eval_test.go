package node

// selftrain_eval_test.go — tests of the idle `eval_job` worker (selftrain_eval.go, ADR-023 slice S2c).
//
// What is covered: body validation (every limit), the preconditions (mode, unknown model, allowed_models, model not
// loaded, not idle yet, daily budget spent), a full run with the request the backend receives, the answer cap, one
// eval at a time, the `idle_work` blocker in the heartbeat, preemption by a real inference job, stopping when an idle
// condition turns false, stopping when the model is unloaded, the per-task deadline and shutdown.
//
// Inputs: the package's mock gateway and mock Ollama (loopback only, no real model). Host readings that a CI runner
// does not control (load average, power source) are fixed through the node's unexported probeHook.
// SECURITY: these tests pin the fail-closed behaviour of the worker: nothing runs unless the node itself is
// idle_ready, nothing loads a model, real work always wins (CWE-400, CWE-636, NIST AC-3).

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// evalNode returns a node opted in for eval jobs with `llama3.2:1b` loaded and every host reading idle. onBattery
// lets a test flip the power source while an eval runs (atomic: the worker reads it from another goroutine).
func evalNode(t *testing.T) (gw *MockGateway, ol *MockOllama, n *Node, onBattery *atomic.Bool) {
	t.Helper()
	gw, ol, n = setup(t)
	onBattery = &atomic.Bool{}
	n.Cfg.SelfTraining.Enabled = true
	n.Cfg.SelfTraining.IdleAfterS = 0                  // no settling period (the config parser's minimum is 60 s)
	n.Cfg.SelfTraining.AllowGPUWithLoadedModels = true // the mock host reports no GPU figure
	n.probeHook = func(p *IdleProbe) {
		p.CPUUtilPct, p.RAMUtilPct, p.TempC, p.UserInputOK, p.OnBattery = 0, 0, 0, false, TriNo
		if onBattery.Load() {
			p.OnBattery = TriYes
		}
	}
	ol.setLoaded("llama3.2:1b")
	cycle(t, n)
	return
}

// evalBody builds an eval_job body; tasks are {id, prompt} pairs.
func evalBody(digest string, maxTok any, tasks ...[2]string) map[string]any {
	ts := []any{}
	for _, t := range tasks {
		ts = append(ts, map[string]any{"id": t[0], "prompt": t[1]})
	}
	return map[string]any{"job_id": "ej1", "model_digest": digest, "tasks": ts, "max_tokens": maxTok}
}

// evalResult sends one eval_job and waits for its command_result.
func evalResult(t *testing.T, gw *MockGateway, n *Node, id string, body map[string]any) map[string]any {
	t.Helper()
	gw.Send(cmd(id, "eval_job", body), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result(id) != nil })
	return gw.Result(id)
}

// evalPrompts lists the non-empty prompts the mock backend received on /api/generate.
func evalPrompts(ol *MockOllama) (out []map[string]any) {
	ol.mu.Lock()
	defer ol.mu.Unlock()
	for _, r := range ol.Requests {
		b, _ := r["body"].(map[string]any)
		if r["path"] == "/api/generate" && b["prompt"] != "" {
			out = append(out, b)
		}
	}
	return
}

func TestEvalJobRejectsInvalidBodies(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	ok := [2]string{"a1", "What is 2+2?"}
	many := make([][2]string, evalMaxTasks+1)
	for i := range many {
		many[i] = [2]string{"t" + strings.Repeat("x", i+1), "p"}
	}
	bad := map[string]map[string]any{
		"digest not hex":        evalBody("nope", 32, ok),
		"digest upper case":     evalBody(strings.Repeat("A", 64), 32, ok),
		"no tasks":              evalBody(d1, 32),
		"too many tasks":        evalBody(d1, 32, many...),
		"max_tokens zero":       evalBody(d1, 0, ok),
		"max_tokens too large":  evalBody(d1, evalMaxTokens+1, ok),
		"max_tokens fractional": evalBody(d1, 1.5, ok),
		"max_tokens missing":    {"job_id": "x", "model_digest": d1, "tasks": []any{map[string]any{"id": "a", "prompt": "p"}}},
		"task id upper case":    evalBody(d1, 32, [2]string{"A1", "p"}),
		"task id with path":     evalBody(d1, 32, [2]string{"../a", "p"}),
		"task id too long":      evalBody(d1, 32, [2]string{strings.Repeat("a", 33), "p"}),
		"duplicate task id":     evalBody(d1, 32, ok, ok),
		"empty prompt":          evalBody(d1, 32, [2]string{"a1", ""}),
		"prompt too long":       evalBody(d1, 32, [2]string{"a1", strings.Repeat("p", evalMaxPromptBytes+1)}),
		"task not an object":    {"job_id": "x", "model_digest": d1, "tasks": []any{"p"}, "max_tokens": 32},
		"tasks not a list":      {"job_id": "x", "model_digest": d1, "tasks": "p", "max_tokens": 32},
	}
	i := 0
	for name, body := range bad {
		i++
		r := evalResult(t, gw, n, "bad"+strings.Repeat("i", i), body)
		if r["ok"] != false || errCode(r) != "invalid_argument" {
			t.Errorf("%s: want invalid_argument, got %v", name, r)
		}
	}
	if got := evalPrompts(ol); len(got) != 0 {
		t.Fatalf("an invalid eval_job must never reach the backend: %v", got)
	}
	// The limits themselves are accepted: 16 tasks, a 1000-byte prompt, 256 tokens.
	full := make([][2]string, evalMaxTasks)
	for i := range full {
		full[i] = [2]string{"t" + strings.Repeat("x", i+1), "p"}
	}
	full[0][1] = strings.Repeat("p", evalMaxPromptBytes)
	if r := evalResult(t, gw, n, "limits", evalBody(d1, evalMaxTokens, full...)); r["ok"] != true {
		t.Fatalf("a body at the limits must run: %v", r)
	}
}

func TestEvalJobPreconditions(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	task := [2]string{"a1", "hello"}
	check := func(id string, body map[string]any, code, msg string) {
		t.Helper()
		if r := evalResult(t, gw, n, id, body); r["ok"] != false || errCode(r) != code || errMsg(r) != msg {
			t.Fatalf("%s: want %s / %s, got %v", id, code, msg, r)
		}
	}
	// A digest the node does not hold; the gateway's idea of a name is never used.
	check("p1", evalBody(strings.Repeat("9", 64), 32, task), "not_found", "model not found")
	// Installed but not loaded: an eval never loads a model.
	check("p2", evalBody(d2, 32, task), "failed_precondition", "model_not_loaded")
	// allowed_models still applies to idle work.
	n.Cfg.AllowedModels = []string{"qwen2.5:7b"}
	check("p3", evalBody(d1, 32, task), "permission_denied", "model_not_allowed")
	n.Cfg.AllowedModels = nil
	// A node in mode DISABLED does no work at all.
	mode := n.Cfg.Mode
	n.Cfg.Mode = "DISABLED"
	check("p4", evalBody(d1, 32, task), "permission_denied", "disabled")
	n.Cfg.Mode = mode
	// Not idle long enough: the gateway asked too early (settling).
	n.Cfg.SelfTraining.IdleAfterS = 600
	check("p5", evalBody(d1, 32, task), "resource_exhausted", "not_idle")
	n.Cfg.SelfTraining.IdleAfterS = 0
	// The day's minute budget is spent.
	n.idle.spend(time.Now(), time.Duration(n.Cfg.SelfTraining.MaxMinutesPerDay)*time.Minute)
	check("p6", evalBody(d1, 32, task), "resource_exhausted", "not_idle")
	if got := evalPrompts(ol); len(got) != 0 {
		t.Fatalf("a refused eval_job must never reach the backend: %v", got)
	}
	ol.mu.Lock()
	loadedD2 := ol.Loaded["llama3.2:3b"]
	ol.mu.Unlock()
	if loadedD2 {
		t.Fatal("an eval must not load a model")
	}
}

func TestEvalJobRunsAndReturnsAnswers(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	// Ensure elapsed time always crosses at least one ~15.6 ms Windows clock tick.
	ol.ChunkDelay = 25 * time.Millisecond
	r := evalResult(t, gw, n, "e1", evalBody(d1, 64, [2]string{"arith_1", "What is 2+2?"}, [2]string{"str_1", "Reverse abc"}))
	if r["ok"] != true {
		t.Fatalf("eval failed: %v", r)
	}
	ev := sub(r, "eval")
	outs, _ := ev["outputs"].([]any)
	if str(ev, "model_digest") != d1 || len(outs) != 2 {
		t.Fatalf("eval result: %v", ev)
	}
	for i, want := range [][2]string{{"arith_1", "echo:What is 2+2?"}, {"str_1", "echo:Reverse abc"}} {
		o, _ := outs[i].(map[string]any)
		if str(o, "id") != want[0] || str(o, "text") != want[1] {
			t.Fatalf("output %d: %v", i, o)
		}
	}
	if _, ok := ev["duration_ms"].(float64); !ok {
		t.Fatalf("duration_ms missing: %v", ev)
	}
	// What the backend was asked: the node's own model name, fixed sampling, a token cap, and keep_alive -1 so the
	// eval does not change how long the model stays loaded.
	reqs := evalPrompts(ol)
	if len(reqs) != 2 {
		t.Fatalf("want 2 generate calls, got %d", len(reqs))
	}
	for _, b := range reqs {
		opt, _ := b["options"].(map[string]any)
		if b["model"] != "llama3.2:1b" || b["keep_alive"] != float64(-1) || b["stream"] != true ||
			opt["num_predict"] != float64(64) || opt["temperature"] != float64(0) || opt["seed"] != float64(42) {
			t.Fatalf("generate request: %v", b)
		}
	}
	// The time spent is booked against the daily budget, and the worker slot is free again.
	waitFor(t, func() bool { return !n.evalBusy.Load() })
	if _, _, minutes := n.idle.snapshot(); minutes <= 0 {
		t.Fatal("eval time must count against max_minutes_per_day")
	}
}

func TestEvalJobAnswerIsCapped(t *testing.T) {
	gw, _, n, _ := evalNode(t)
	// The mock echoes the prompt: about 900 bytes of two-byte characters come back, far over the 400-byte cap.
	r := evalResult(t, gw, n, "cap", evalBody(d1, 256, [2]string{"long_1", strings.TrimSpace(strings.Repeat("é ", 300))}))
	outs, _ := sub(r, "eval")["outputs"].([]any)
	if r["ok"] != true || len(outs) != 1 {
		t.Fatalf("eval failed: %v", r)
	}
	text := str(outs[0].(map[string]any), "text")
	if len(text) > evalMaxAnswerBytes || len(text) < evalMaxAnswerBytes-4 || !utf8.ValidString(text) {
		t.Fatalf("answer must be cut to at most %d bytes of valid UTF-8, got %d", evalMaxAnswerBytes, len(text))
	}
}

// slowEval starts an eval whose first answer takes several seconds and waits until the backend is working on it.
func slowEval(t *testing.T, gw *MockGateway, ol *MockOllama, n *Node, id string, tasks ...[2]string) {
	t.Helper()
	ol.mu.Lock()
	ol.ChunkDelay = 50 * time.Millisecond
	ol.mu.Unlock()
	gw.Send(cmd(id, "eval_job", evalBody(d1, 64, tasks...)), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return n.evalBusy.Load() && len(evalPrompts(ol)) > 0 })
}

func TestEvalJobOneAtATimeAndPreemptedByRealWork(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	slowEval(t, gw, ol, n, "slow", [2]string{"a1", manyWords})
	// A second eval is refused while the first runs.
	if r := evalResult(t, gw, n, "second", evalBody(d1, 32, [2]string{"a1", "hi"})); errCode(r) != "resource_exhausted" || errMsg(r) != "busy" {
		t.Fatalf("second eval must be refused as busy: %v", r)
	}
	// The heartbeat says why the node is not idle: its own idle job.
	hb := sub(gw.Heartbeats[len(gw.Heartbeats)-1], "status")
	blocked, _ := hb["idle_blocked_by"].([]any)
	if hb["idle_ready"] != false || len(blocked) != 1 || blocked[0] != "idle_work" {
		t.Fatalf("heartbeat during an eval: ready=%v blocked=%v", hb["idle_ready"], blocked)
	}
	// Real work arrives: the eval yields at once and the inference job runs.
	started := time.Now()
	gw.Send(cmd("real", "run_inference", map[string]any{"job_id": "jr", "model_digest": d1, "prompt": strings.TrimSpace(strings.Repeat("w ", 30))}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("slow") != nil })
	if r := gw.Result("slow"); r["ok"] != false || errCode(r) != "aborted" || errMsg(r) != "preempted" {
		t.Fatalf("eval must be preempted by real work: %v", r)
	}
	if d := time.Since(started); d > 3*time.Second {
		t.Fatalf("preemption took %v", d)
	}
	waitFor(t, func() bool { return hasEvent(gw, "jr", "completed") })
	waitFor(t, func() bool { return !n.evalBusy.Load() })
	if _, _, minutes := n.idle.snapshot(); minutes <= 0 {
		t.Fatal("a preempted eval still counts against the daily budget")
	}
}

func TestEvalJobStopsWhenIdleConditionIsLost(t *testing.T) {
	gw, ol, n, onBattery := evalNode(t)
	n.Cfg.SelfTraining.PreemptS = 1 // a full idle probe every 0.5 s
	slowEval(t, gw, ol, n, "slow", [2]string{"a1", manyWords})
	onBattery.Store(true) // the laptop is unplugged while the eval runs
	started := time.Now()
	waitFor(t, func() bool { return gw.Result("slow") != nil })
	if r := gw.Result("slow"); r["ok"] != false || errCode(r) != "aborted" || errMsg(r) != "idle_lost" {
		t.Fatalf("eval must stop when an idle condition is lost: %v", r)
	}
	if d := time.Since(started); d > 3*time.Second {
		t.Fatalf("stopping took %v, preempt_s is 1", d)
	}
}

func TestEvalJobStopsWhenModelIsUnloaded(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	slowEval(t, gw, ol, n, "slow", [2]string{"a1", "one two three four five six"}, [2]string{"a2", "second task"})
	// The model is unloaded while the first task runs (an operator, unload_model, memory pressure).
	ol.mu.Lock()
	delete(ol.Loaded, "llama3.2:1b")
	ol.mu.Unlock()
	waitFor(t, func() bool { return gw.Result("slow") != nil })
	if r := gw.Result("slow"); r["ok"] != false || errCode(r) != "aborted" || errMsg(r) != "model_unloaded" {
		t.Fatalf("eval must stop when its model is unloaded: %v", r)
	}
	// SECURITY: the second prompt was never sent; sending it would have made the backend load the model again.
	if got := evalPrompts(ol); len(got) != 1 {
		t.Fatalf("want exactly one generate call, got %d", len(got))
	}
}

func TestEvalJobTaskDeadline(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	old := evalTaskTimeout
	evalTaskTimeout = 200 * time.Millisecond
	t.Cleanup(func() { evalTaskTimeout = old })
	ol.mu.Lock()
	ol.Hang = 5 * time.Second // the backend accepts the request and never answers
	ol.mu.Unlock()
	started := time.Now()
	r := evalResult(t, gw, n, "hang", evalBody(d1, 32, [2]string{"a1", "hello"}))
	if r["ok"] != false || errCode(r) != "unavailable" || errMsg(r) != "backend unavailable" {
		t.Fatalf("a stalled backend must end the eval as unavailable: %v", r)
	}
	if d := time.Since(started); d > 3*time.Second {
		t.Fatalf("deadline took %v", d)
	}
	waitFor(t, func() bool { return !n.evalBusy.Load() })
}

func TestEvalJobEndsOnShutdown(t *testing.T) {
	gw, ol, n, _ := evalNode(t)
	ol.mu.Lock()
	ol.Hang = 30 * time.Second
	ol.mu.Unlock()
	gw.Send(cmd("sd", "eval_job", evalBody(d1, 32, [2]string{"a1", "hello"})), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return n.evalBusy.Load() && len(evalPrompts(ol)) > 0 })
	started := time.Now()
	n.Shutdown()
	waitFor(t, func() bool { return !n.evalBusy.Load() })
	if d := time.Since(started); d > 3*time.Second {
		t.Fatalf("the idle worker held shutdown for %v", d)
	}
}
