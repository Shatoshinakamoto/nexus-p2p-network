package fleetview

// report.go -- filters and totals over the index of sessions and use.
//
// Inputs / trust boundaries: records that passed usage.go, and this machine's own verified fleet log, which alone decides
// what a machine is called and whether it still belongs to the fleet. Outputs: one Report for people and programs.
//
// Security controls: CWE-863 (a machine that is not a member now is marked, and its numbers are kept out of the totals),
// CWE-290 (labels come from the signed log, never from a record), NIST AC-2(3), AU-6.
//
// Dependencies: Go standard library; internal/fleet.

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// What a machine is to the fleet at the moment of the report.
const (
	StandingMember  = "member"
	StandingRemoved = "removed"
	StandingUnknown = "not_member"
)

// MaxShownSessions is how many sessions a report lists, newest first. The totals count all of them.
const MaxShownSessions = 200

// longestSession is after how long a session that still says "running" is shown as lost: a grant runs for six hours at most.
const longestSession = 12 * time.Hour

// Filter picks records. Empty fields pick everything.
type Filter struct {
	Label     string
	From, To  string // days, both included
	Model     string
	HaveLabel bool // Label counts, also when it is ""
}

// Amount is a sum of use records.
type Amount struct {
	Calls     int64 `json:"calls"`
	Failed    int64 `json:"failed"`
	TokensIn  int64 `json:"tokens_in"`
	TokensOut int64 `json:"tokens_out"`
}

func (a *Amount) add(r *Record) {
	a.Calls += r.Calls
	a.Failed += r.Failed
	a.TokensIn += r.TokensIn
	a.TokensOut += r.TokensOut
}

// Named is the sum for one day or one model.
type Named struct {
	Name string `json:"name"`
	Amount
}

// Machine is the sum for one machine.
type Machine struct {
	Device   string `json:"device"`
	ID       string `json:"id"`
	Label    string `json:"label"`
	Standing string `json:"standing"`
	Self     bool   `json:"this_machine"`
	Synced   int64  `json:"synced"` // when its records came last; 0 for this machine
	Sessions int    `json:"sessions"`
	Amount
}

// SessionLine is one agent session.
type SessionLine struct {
	Device   string `json:"device"`
	Label    string `json:"label"`
	Standing string `json:"standing"`
	Record
}

// Report is the answer to a filter. Total, Days and Models count the members of the fleet only; NotMembers holds the rest.
type Report struct {
	Machines     []Machine     `json:"machines"`
	Days         []Named       `json:"days"`
	Models       []Named       `json:"models"`
	Total        Amount        `json:"total"`
	NotMembers   Amount        `json:"not_members"`
	Sessions     []SessionLine `json:"sessions"`
	SessionCount int           `json:"session_count"`
}

// NewReport adds up the index. self is this machine's key.
func NewReport(own []Record, from []Remote, l *fleet.Log, self string, f Filter, now time.Time) *Report {
	label := map[string]string{}
	for _, m := range l.State().Members {
		label[m.Device] = m.Label
	}
	rep := &Report{Machines: []Machine{}, Sessions: []SessionLine{}}
	days, models := map[string]*Amount{}, map[string]*Amount{}
	sum := func(m map[string]*Amount, name string, r *Record) {
		if m[name] == nil {
			m[name] = &Amount{}
		}
		m[name].add(r)
	}
	all := append([]Remote{{Device: self, Records: own}}, slices.DeleteFunc(slices.Clone(from), func(r Remote) bool { return r.Device == self })...)
	for i, dev := range all {
		m := Machine{Device: dev.Device, ID: fleet.DeviceID(dev.Device), Standing: StandingUnknown, Self: i == 0, Synced: dev.Synced}
		if name, ok := label[dev.Device]; ok {
			m.Label, m.Standing = name, StandingMember
		} else if l.IsRemoved(dev.Device) {
			m.Standing = StandingRemoved // SECURITY: a removal wins over whatever its records say (NIST AC-2(3))
		}
		if f.HaveLabel && (m.Label != f.Label || m.Standing != StandingMember) {
			continue
		}
		for k := range dev.Records {
			r := dev.Records[k]
			if f.From != "" && r.Day < f.From || f.To != "" && r.Day > f.To || f.Model != "" && r.Model != f.Model {
				continue
			}
			if r.Kind == KindSession {
				m.Sessions++
				if r.State == StateRunning && now.Sub(time.Unix(r.Started, 0)) > longestSession {
					r.State = StateLost
				}
				rep.Sessions = append(rep.Sessions, SessionLine{Device: m.Device, Label: m.Label, Standing: m.Standing, Record: r})
				continue
			}
			m.add(&r)
			if m.Standing != StandingMember {
				rep.NotMembers.add(&r)
				continue
			}
			rep.Total.add(&r)
			sum(days, r.Day, &r)
			sum(models, r.Model, &r)
		}
		rep.Machines = append(rep.Machines, m)
	}
	named := func(m map[string]*Amount) []Named {
		out := make([]Named, 0, len(m))
		for name, a := range m {
			out = append(out, Named{name, *a})
		}
		slices.SortFunc(out, func(a, b Named) int { return strings.Compare(a.Name, b.Name) })
		return out
	}
	rep.Days, rep.Models = named(days), named(models)
	slices.SortFunc(rep.Sessions, func(a, b SessionLine) int {
		return cmp.Or(cmp.Compare(b.Started, a.Started), strings.Compare(a.ID, b.ID))
	})
	rep.SessionCount = len(rep.Sessions)
	rep.Sessions = rep.Sessions[:min(len(rep.Sessions), MaxShownSessions)]
	return rep
}
