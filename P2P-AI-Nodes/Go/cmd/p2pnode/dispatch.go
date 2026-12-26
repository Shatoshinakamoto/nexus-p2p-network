package main

// dispatch.go -- `p2pnode --fleet-op dispatch`: ask the gateway which of my machines fits a job best (SHP-N6;
// docs/commands/p2pnode-fleet.md, docs/features/fleet-dispatch.md).
//
// Inputs / trust boundaries: arguments of the person at this machine; the gateway's answer is untrusted and checked in
// internal/node/fleet_ask.go. Outputs: a table for a person, or with --json one JSON object of public values, on stdout.
//
// Security: the question is signed with the existing identity key and goes only over verified https (or to loopback); it
// starts nothing and changes nothing, so no "yes" is asked. Every printed text is from a fixed list or from this machine's
// own verified fleet log (CWE-117, CWE-150); the API key is never an argument (CWE-214) and never printed (CWE-532).
// Exit codes: those of --fleet-op.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// dispatchFlags are the arguments that go with --fleet-op dispatch only.
type dispatchFlags struct {
	model  string
	vramGB int
	json   bool
}

// check says whether a's arguments fit the dispatch action. online: --config was given.
func (a *fleetFlags) checkDispatch(online bool) error {
	switch {
	case a.op != "dispatch" && a.dispatchFlags != (dispatchFlags{}):
		return errors.New("--fleet-model, --fleet-min-vram-gb and --json go with --fleet-op dispatch")
	case a.op != "dispatch":
		return nil
	case !online || a.log == "":
		return errors.New("dispatch needs --config (the gateway to ask) and --fleet-log (this machine's copy of the fleet log)")
	case a.device != "" || a.yes || a.interval != 0 || a.listen != "":
		return errors.New("dispatch takes no --fleet-device, --fleet-yes, --fleet-interval or --fleet-listen")
	case !fleet.ValidLabel(a.label):
		return errors.New("--fleet-label must be one of " + strings.Join(fleet.Labels, ", "))
	case a.vramGB < 0 || a.vramGB > fleet.MaxAskVRAMGB:
		return errors.New("--fleet-min-vram-gb must be between 0 and " + strconv.Itoa(fleet.MaxAskVRAMGB))
	}
	return nil
}

// fleetDispatch asks once and prints the ranking.
func fleetDispatch(ctx context.Context, a fleetFlags, id *node.Identity, l *fleet.Log, carrier *node.FleetCarrier, emit func(any),
	stdout io.Writer, refused func(error, map[string]any) int) int {
	ans, err := carrier.Dispatch(ctx, id, l, node.DispatchWanted{Model: a.model, Label: a.label, MinVRAMGB: a.vramGB}, time.Now())
	if err != nil {
		return refused(err, nil)
	}
	if a.json {
		emit(map[string]any{"ok": true, "action": "dispatch", "fleet_id": ans.FleetID, "model": a.model, "label": a.label,
			"min_vram_gb": a.vramGB, "ranked": ans.Ranked, "unavailable": ans.Unavailable})
		return 0
	}
	fmt.Fprint(stdout, dispatchText(ans))
	return 0
}

// dispatchText is the ranking for a person.
func dispatchText(ans *node.DispatchAnswer) string {
	var b strings.Builder
	or := func(s, other string) string {
		if s == "" {
			return other
		}
		return s
	}
	if len(ans.Ranked) == 0 {
		b.WriteString("None of your machines can take this job now.\n")
	} else {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PLACE\tDEVICE\tLABEL\tNODE\tFREE\tRUNNING\tGPU GB\tRAM GB\tCORES\tTOKENS/S\tWHY")
		for _, r := range ans.Ranked {
			free, tps := "?", "-"
			if r.FreeSlots != nil {
				free = strconv.Itoa(*r.FreeSlots)
			}
			if r.DecodeTPS > 0 {
				tps = strconv.FormatFloat(r.DecodeTPS, 'f', 1, 64)
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%d\t%g\t%g\t%d\t%s\t%s\n", r.Rank, r.DeviceID[:12], or(r.Label, "-"), or(r.Node, "-"), free,
				r.Inflight, r.VRAMGB, r.RAMGB, r.CPUCores, tps, strings.ReplaceAll(strings.Join(r.Why, ", "), "_", " "))
		}
		_ = w.Flush()
	}
	if len(ans.Unavailable) > 0 {
		b.WriteString("Not now:\n")
		for _, o := range ans.Unavailable {
			fmt.Fprintf(&b, "  %s  %-8s  %s\n", o.DeviceID[:12], or(o.Label, "-"), strings.ReplaceAll(o.Reason, "_", " "))
		}
	}
	return b.String()
}
