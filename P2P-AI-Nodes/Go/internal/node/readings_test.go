// readings_test.go checks the /status readings (readings.go, G3): shape, limits, and that numbers only appear.
package node

import "testing"

func TestStatusReadings(t *testing.T) {
	n := &Node{}
	n.Cfg.MaxCPUUtilPct, n.Cfg.MaxGPUUtilPct, n.Cfg.MaxRAMUtilPct, n.Cfg.MaxTempC = 90, 80, 70, 60
	r := n.currentReadings()
	for _, k := range []string{"cpu_util_pct", "gpu_util_pct", "ram_util_pct", "temp_c", "limits"} {
		if _, has := r[k]; !has {
			t.Fatalf("missing %s", k)
		}
	}
	if r["gpu_util_pct"] != nil || r["temp_c"] != nil { // no GPUs known: null, not 0
		t.Fatalf("unknown GPU readings must be null: %v", r)
	}
	l := r["limits"].(map[string]any)
	if l["max_cpu_util_pct"] != float64(90) || l["max_temp_c"] != float64(60) {
		t.Fatalf("limits: %v", l)
	}
}
