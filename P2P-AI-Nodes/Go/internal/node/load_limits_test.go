package node

// load_limits_test.go -- max_cpu_util_pct, max_gpu_util_pct and max_temp_c are checked (Config.boundLoadLimits), and a
// standby upstream cannot unload a model while the main upstream has work (ADR-039 M1, CWE-400).

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestLoadLimitsBounded(t *testing.T) {
	base := `{"node_name":"t","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("a", 64) + `"`
	for key, top := range map[string]float64{"max_cpu_util_pct": 100, "max_gpu_util_pct": 100, "max_temp_c": 110} {
		get := func(c Config) float64 {
			return map[string]float64{"max_cpu_util_pct": c.MaxCPUUtilPct, "max_gpu_util_pct": c.MaxGPUUtilPct, "max_temp_c": c.MaxTempC}[key]
		}
		for in, want := range map[float64]float64{0: 0, 80: 80, top: top, top + 0.5: top, 950: top} {
			c, err := ParseConfig([]byte(fmt.Sprintf(`%s,%q:%g}`, base, key, in)))
			if err != nil || get(c) != want {
				t.Fatalf("%s %g: got %g, %v", key, in, get(c), err)
			}
			if (in > top) != (len(c.Notes) == 1 && strings.Contains(c.Notes[0], key)) {
				t.Fatalf("%s %g: notes %v", key, in, c.Notes)
			}
		}
		for _, bad := range []string{"-1", `"90"`, "true"} {
			if _, err := ParseConfig([]byte(base + `,"` + key + `":` + bad + "}")); err == nil {
				t.Fatalf("%s %s accepted", key, bad)
			}
		}
	}
}

func TestStandbyCannotUnloadWhileMainIsBusy(t *testing.T) {
	gw, _, n := pullNode(t, 100, 0)
	if err := n.Cycle(); err != nil { // signs in, so results reach the gateway
		t.Fatal(err)
	}
	n.HandleCommand(cmd("load", "load_model", map[string]any{"model": map[string]any{"name": "llama3.2:1b", "digest": d1}}))
	waitFor(t, func() bool { return gw.Result("load") != nil })
	if gw.Result("load")["ok"] != true {
		t.Fatalf("load: %v", gw.Result("load"))
	}
	now := time.Now()
	s := NewScheduler(SchedPolicy{Mode: UpstreamMainFirst, MaxConcurrent: 2, QueueDepth: 2, QueueWait: time.Minute,
		MainIdle: time.Minute, ReserveForMain: 1}, []string{MainUpstream, "g2"}, nil)
	s.now = func() time.Time { return now }
	n.Exec.Sched, n.up = s, "g2"
	s.SetOnline(MainUpstream, true)
	s.SetOnline("g2", true)
	if s.TryStart(MainUpstream) != "run" {
		t.Fatal("main job")
	}
	unload := func(id string) {
		t.Helper()
		gw.Send(cmd(id, "unload_model", map[string]any{"digest": d1}), EnvOpts{})
		if err := n.Cycle(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return gw.Result(id) != nil })
	}
	unload("busy")
	if r := gw.Result("busy"); errCode(r) != "resource_exhausted" || errMsg(r) != "main upstream busy" {
		t.Fatalf("standby unloaded main's model: %v", r)
	}
	// A command that passed the first check and then waited behind a load is checked again when it runs.
	n.HandleCommand(cmd("late", "unload_model", map[string]any{"digest": d1}))
	waitFor(t, func() bool { return gw.Result("late") != nil })
	if errCode(gw.Result("late")) != "resource_exhausted" {
		t.Fatalf("late: %v", gw.Result("late"))
	}
	// Main is done and idle: the standby gateway may unload; main itself always may.
	s.Done(MainUpstream)
	now = now.Add(2 * time.Minute)
	unload("idle")
	if gw.Result("idle")["ok"] != true {
		t.Fatalf("idle: %v", gw.Result("idle"))
	}
}
