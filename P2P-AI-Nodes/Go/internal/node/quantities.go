package node

// quantities.go -- the capability field `quantities` (OMS-N2): this node's memory, line speed and latency as numbers
// that carry their unit, so a gateway can refuse a wrong unit instead of believing a wrong number.
//
// Inputs / trust boundary: the hardware record the node probed and two optional config values written by its operator
// (checked at start, fail closed). Output: a small text map inside the capabilities message.
// Security controls: CWE-1284 / NIST SI-10 (one shared unit table, package quantity), CWE-200 (only sizes the message
// already carries, plus what the operator chose to state).
// Dependencies: package quantity of this module.

import (
	"strconv"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/quantity"
)

// Largest accepted config values; equal to the gateway's own limits (node_quantities.go there).
const (
	maxLinkBandwidth = int64(1) << 40 // bytes per second
	maxLinkLatency   = int64(60)      // seconds
)

// validateLink checks link_bandwidth and link_latency. Empty means "not stated".
func validateLink(c *Config) error {
	if c.LinkBandwidth != "" {
		if q, err := quantity.Parse(c.LinkBandwidth, quantity.Rate); err != nil {
			return cfgErr("link_bandwidth %v", err)
		} else if q.IsZero() || q.Cmp(maxLinkBandwidth) > 0 {
			return cfgErr("link_bandwidth is out of range")
		}
	}
	if c.LinkLatency != "" {
		if q, err := quantity.Parse(c.LinkLatency, quantity.Time); err != nil {
			return cfgErr("link_latency %v", err)
		} else if q.Cmp(maxLinkLatency) > 0 {
			return cfgErr("link_latency is out of range")
		}
	}
	return nil
}

// quantitiesWire is the `quantities` field: vram (the largest single device) and ram in bytes, and the two link values
// when the operator set them.
func (n *Node) quantitiesWire() map[string]any {
	var vram int64
	for _, g := range n.HW.GPUs {
		vram = max(vram, int64(g.VRAMGB*gb))
	}
	out := map[string]any{"vram": strconv.FormatInt(max(0, vram), 10) + "B",
		"ram": strconv.FormatInt(max(0, int64(n.HW.RAMGB*gb)), 10) + "B"}
	if n.Cfg.LinkBandwidth != "" {
		out["bandwidth"] = n.Cfg.LinkBandwidth
	}
	if n.Cfg.LinkLatency != "" {
		out["latency"] = n.Cfg.LinkLatency
	}
	return out
}
