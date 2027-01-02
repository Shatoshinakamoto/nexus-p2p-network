package gateway

// node_quantities.go -- what a node says about its hardware, as numbers with units (OMS-N2).
//
// Purpose: the older capability fields carry their unit in the field name (vram_total_bytes, vram_gb), so a node that
// sends gigabytes where bytes belong is silently believed. The optional capability `quantities` states the unit with
// the number: {"vram": "24GiB", "ram": "64GiB", "bandwidth": "12.5MB/s", "latency": "20ms"}.
//
// Inputs / trust boundary: the capabilities message of an attached node (UNTRUSTED). Outputs: checked, exact values;
// vram and ram can only LOWER what the older fields claim; bandwidth and latency are shown to the operator and change
// no routing.
//
// Security controls:
//   - CWE-1284 / NIST SI-10: a wrong dimension ("20ms" as vram), an unknown unit or a bare number refuses the whole
//     message with 400, so a wrong number never reaches routing.
//   - CWE-20: only the four names in nodeQuantityRules, only strings, a hard upper limit for each.
//   - CWE-345 / NIST AC-6: a claim can narrow what a node gets, never widen it; the operator's approval still caps it.
//   - CWE-117: refusals name the field and a fixed reason, never the node's text.
//
// Dependencies: the shared package quantity of the node module (both sides use the same unit table).

import (
	"math"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/quantity"
)

// nodeQuantityRules is the allow-list: each name, what it measures and its largest believable value in base units.
var nodeQuantityRules = map[string]struct {
	dim quantity.Dim
	max int64
}{
	"vram":      {quantity.Data, 1 << 50}, // the largest single device, in bytes (same bound as claimsOf)
	"ram":       {quantity.Data, 1 << 50},
	"bandwidth": {quantity.Rate, 1 << 40}, // the node's own line to the internet, bytes per second (about 8.8 Tbit/s)
	"latency":   {quantity.Time, 60},      // round trip to its gateway, seconds
}

// parseNodeQuantities reads the optional capability field `quantities`. Missing is fine (nil, ""). why is a fixed
// text naming the first refused field in the rules' order of names.
func parseNodeQuantities(v any) (out map[string]quantity.Quantity, why string) {
	if v == nil {
		return nil, ""
	}
	m, ok := v.(Map)
	if !ok || len(m) > len(nodeQuantityRules) {
		return nil, "quantities must be an object of vram, ram, bandwidth and latency"
	}
	out = make(map[string]quantity.Quantity, len(m))
	for _, name := range []string{"vram", "ram", "bandwidth", "latency"} {
		raw, has := m[name]
		if !has {
			continue
		}
		s, isText := raw.(string)
		if !isText { // SECURITY: a bare number has no unit, so it is refused instead of guessed (CWE-1284)
			return nil, "quantities." + name + " must be text with a unit"
		}
		q, err := quantity.Parse(s, nodeQuantityRules[name].dim)
		if err != nil {
			return nil, "quantities." + name + " " + err.Error() // fixed texts only (CWE-117)
		}
		if q.Cmp(nodeQuantityRules[name].max) > 0 {
			return nil, "quantities." + name + " is out of range"
		}
		out[name] = q
	}
	if len(out) != len(m) { // SECURITY: an unknown name is refused, so a typo is seen and not ignored (CWE-20)
		return nil, "quantities has an unknown name: use vram, ram, bandwidth and latency"
	}
	return out, ""
}

// narrowGB lowers a claim of gb gibibytes to q when q is set and smaller; it never raises it (CWE-345). Rounded to
// two decimals like the older fields.
func narrowGB(gb float64, q map[string]quantity.Quantity, name string) float64 {
	v, ok := q[name]
	if !ok {
		return gb
	}
	b, _ := v.Base().Float64() // at most 2^50 bytes: exact enough for a two-decimal display value
	return math.Min(gb, math.Round(b/(1<<30)*100)/100)
}

// quantitiesView is the operator's view of the claims: the node's own text, which passed the unit pattern.
func quantitiesView(q map[string]quantity.Quantity) Map {
	if len(q) == 0 {
		return nil
	}
	out := Map{}
	for name, v := range q {
		out[name] = v.Text()
	}
	return out
}
