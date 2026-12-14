// readings.go adds the node's current resource readings to GET /status (design gap G3, PRC-B-36b).
//
// Inputs: the node's own measurements (CPU, RAM, GPU utilisation, temperature) and its own admission limits.
// Output: a "readings" object with cpu_util_pct, gpu_util_pct, ram_util_pct, temp_c and "limits" with the same
// names as NODE-SPEC section 4. Unknown values are reported as null, never as 0, so a chart does not draw a
// false idle machine.
//
// SECURITY: /status is loopback only (node.go startStatus, CWE-668); numbers only, no hostnames, paths, prompts
// or tokens (CWE-200); read-only, nothing is configured here; the readings are the same ones used for admission
// (NODE-SPEC section 4), measured now, with no new probe or process (CWE-400: no extra polling load beyond the
// per-request call the app already makes).
package node

// currentReadings returns the live readings and the limits they are judged against.
func (n *Node) currentReadings() map[string]any {
	u, t, _, gpus := n.liveGPUs()
	ramPct, ramAvail := ramStatus(int64(n.HW.RAMGB * gb))
	r := map[string]any{"cpu_util_pct": cpuUtilPct(), "gpu_util_pct": nil, "temp_c": nil, "ram_util_pct": nil}
	if len(gpus) > 0 {
		r["gpu_util_pct"], r["temp_c"] = u, t
	}
	if ramAvail >= 0 { // (0, -1) means unknown (mem.go)
		r["ram_util_pct"] = ramPct
	}
	r["limits"] = map[string]any{"max_cpu_util_pct": n.Cfg.MaxCPUUtilPct, "max_gpu_util_pct": n.Cfg.MaxGPUUtilPct,
		"max_ram_util_pct": n.Cfg.MaxRAMUtilPct, "max_temp_c": n.Cfg.MaxTempC}
	return r
}
