package gateway

// embodied_consensus.go -- consensus skills and errand recipes in the embodied commons (rows ENW-3 and EMB-45 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-commons.md section 11). Part of
// GATEWAY_EMBODIED_COMMONS=on; no switch of its own.
//
//	GET /v1/embodied/consensus?kind=skills|recipes[&app=][&name=]
//
// For each (kind, app, app fingerprint, name) the commons compares the step lists that distinct publisher keys
// published (newest pack per publisher). An entry is listed only when at least k distinct publishers
// (GATEWAY_EMBODIED_WARN_K, default 5) published it: for recipes this is EMB-45's "published only above k distinct
// contributors" rule, for skills it is ENW-3's "k publishers agree". An entry is "agreed" only when at least k
// publishers published the SAME whole list, and then that list is shown; otherwise the most common step per position
// is shown, where a list that already ended votes for ending. Each position carries how many publishers have that
// step there; positions under k are marked "disputed". (Until 2026-12-22 positions alone decided: one publisher with a
// longer list hid an agreement, and steps of different lists could add up to an "agreed" list nobody published. Same
// rule and shared vector as nexus-database crates/nxdb/src/serve_consensus.rs.)
// The combined score is the mean commons score of the agreeing packs.
//
// Skills are compared by (action kind, target, expected screen before, expected screen after); recipes by (text,
// needs, checkpoint). Entries carry no publisher keys and no uploader ids, only counts (CWE-359), and only content
// that already passed the publish checks (signature, irreversible-step refusal ENW-12, recipe value guard EMB-45).
//
// Trust boundaries: the inputs are packs already verified at publish; agreement is a signal, not trust: nodes still
// import only from keys their owner lists (ENW-R4). Distinct publishers can be one person with many keys (Sybil);
// the k threshold raises the cost and the per-key publish caps bound it (CWE-770). Bounded output: 200 entries.
//
// Dependencies: Go standard library; node module package embodiedpack (pack and recipe readers).

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

// consItem is one skill or recipe of one pack, reduced to comparable steps.
type consItem struct {
	Kind, App, FP, Name string
	Keys, Show          []string // comparison key and display text per step
}

var consNameRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// packHasFP reports whether a pack names the fingerprint value fp (ENW-11).
func packHasFP(p *commonsPack, fp string) bool {
	for _, f := range p.AppFPs {
		if f.Value == fp {
			return true
		}
	}
	return false
}

func fpOf(p *commonsPack, app string) string {
	for _, f := range p.AppFPs {
		if f.App == app {
			return f.Kind + ":" + f.Value
		}
	}
	return ""
}

// consensusItems reads a stored pack's skills and recipes. A pack that cannot be read adds nothing (fail closed).
func consensusItems(p *commonsPack) []consItem {
	v, err := embodiedpack.Parse(p.raw, commonsMaxPackBytes, time.UnixMilli(p.AddedAt).Add(time.Minute))
	if err != nil {
		return nil
	}
	var out []consItem
	if seg, ok := v.Pack.Segments["skills"]; ok {
		var s struct {
			Skills []struct {
				Skill struct {
					App   string `json:"app"`
					Name  string `json:"name"`
					Steps []struct {
						Action struct {
							Kind   string `json:"kind"`
							Target string `json:"target"`
						} `json:"action"`
						From string `json:"expect_from"`
						To   string `json:"expect_to"`
					} `json:"steps"`
				} `json:"skill"`
			} `json:"skills"`
		}
		if json.Unmarshal([]byte(seg), &s) == nil {
			for _, sk := range s.Skills {
				it := consItem{Kind: "skills", App: sk.Skill.App, Name: sk.Skill.Name, FP: fpOf(p, sk.Skill.App)}
				if !consNameRe.MatchString(it.App) || !consNameRe.MatchString(it.Name) || len(sk.Skill.Steps) == 0 || len(sk.Skill.Steps) > 200 {
					continue
				}
				for _, st := range sk.Skill.Steps {
					it.Keys = append(it.Keys, st.Action.Kind+"\x00"+st.Action.Target+"\x00"+st.From+"\x00"+st.To)
					it.Show = append(it.Show, truncate(st.Action.Kind+" "+st.Action.Target, 160))
				}
				out = append(out, it)
			}
		}
	}
	if rs, err := embodiedpack.Recipes(v); err == nil {
		for _, r := range rs {
			app := ""
			if r.App != nil {
				app = *r.App
			}
			it := consItem{Kind: "recipes", App: app, Name: r.Name, FP: fpOf(p, app)}
			for _, st := range r.Steps {
				cp := "0"
				if st.Checkpoint {
					cp = "1"
				}
				needs := append([]string(nil), st.Needs...)
				sort.Strings(needs)
				it.Keys = append(it.Keys, st.Text+"\x00"+strings.Join(needs, ",")+"\x00"+cp)
				it.Show = append(it.Show, st.Text)
			}
			out = append(out, it)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// agreedList returns the step list to show for the lists of distinct publishers: the whole list most publishers
// published when at least k did, else the most common step per position, where a list that already ended votes for
// ending. Ties go to the smaller list or step (ending first), so the answer does not depend on map order.
//
// Security: "agreed" is then only ever said of a list that k publishers really signed (CWE-345).
func agreedList(lists [][]string, k int) []string {
	slices.SortFunc(lists, slices.Compare[[]string])
	var best []string
	bestN := 0
	for i := 0; i < len(lists); {
		j := i + 1
		for j < len(lists) && slices.Equal(lists[i], lists[j]) {
			j++
		}
		if j-i > bestN {
			best, bestN = lists[i], j-i
		}
		i = j
	}
	if bestN >= k {
		return best
	}
	out := []string{}
	for {
		votes, ended := map[string]int{}, 0
		for _, l := range lists {
			if len(out) < len(l) {
				votes[l[len(out)]]++
			} else {
				ended++
			}
		}
		step, n := "", 0
		for key, c := range votes {
			if c > n || (c == n && key < step) {
				step, n = key, c
			}
		}
		if ended >= n {
			return out
		}
		out = append(out, step)
	}
}

// commonsConsensus handles GET /v1/embodied/consensus.
func (g *Gateway) commonsConsensus(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	kind, app, name := q.Get("kind"), q.Get("app"), q.Get("name")
	if (kind != "skills" && kind != "recipes") || (app != "" && !consNameRe.MatchString(app)) || (name != "" && !consNameRe.MatchString(name)) {
		return newErr(400, "kind must be skills or recipes; app and name 1-64 of A-Z a-z 0-9 . _ : -", "invalid_request")
	}
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	type member struct {
		it      consItem
		created int64
		score   float64
	}
	groups := map[string]map[string]member{} // group key -> publisher -> newest item
	for _, p := range c.packs {
		for _, it := range p.cons {
			if it.Kind != kind || (app != "" && it.App != app) || (name != "" && it.Name != name) {
				continue
			}
			gk := it.App + "\x00" + it.FP + "\x00" + it.Name
			if groups[gk] == nil {
				groups[gk] = map[string]member{}
			}
			if old, has := groups[gk][p.Publisher]; !has || p.CreatedAt > old.created {
				sm := c.summaryLocked(p, nil)
				groups[gk][p.Publisher] = member{it: it, created: p.CreatedAt, score: sm["score"].(float64)}
			}
		}
	}
	k := c.warnK
	out := []Map{}
	for _, ms := range groups {
		// SECURITY/privacy: nothing is listed below k distinct publishers (EMB-45 k-anonymity, ENW-3).
		if len(ms) < k {
			continue
		}
		var any consItem
		lists := make([][]string, 0, len(ms))
		for _, m := range ms {
			any = m.it
			lists = append(lists, m.it.Keys)
		}
		majority := agreedList(lists, k)
		steps := make([]Map, 0, len(majority))
		for i, key := range majority {
			agree, show := 0, ""
			for _, m := range ms {
				if i < len(m.it.Keys) && m.it.Keys[i] == key {
					agree++
					show = m.it.Show[i]
				}
			}
			st := Map{"n": i + 1, "step": show, "agree": agree, "of": len(ms), "agreed": agree >= k}
			if agree < k {
				st["disputed"] = true
			}
			steps = append(steps, st)
		}
		// Combined score: mean score of the publishers whose whole list equals the shown list.
		sum, n := 0.0, 0
		for _, m := range ms {
			if slices.Equal(m.it.Keys, majority) {
				sum += m.score
				n++
			}
		}
		e := Map{"kind": kind, "app": any.App, "name": any.Name, "publishers": len(ms), "agreeing": n, "agreed": n >= k, "steps": steps, "k": k}
		if any.FP != "" {
			e["app_fp"] = any.FP
		}
		if n > 0 {
			e["score"] = float64(int(sum/float64(n)*1000+0.5)) / 1000
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i]["publishers"].(int) != out[j]["publishers"].(int) {
			return out[i]["publishers"].(int) > out[j]["publishers"].(int)
		}
		return out[i]["app"].(string)+out[i]["name"].(string) < out[j]["app"].(string)+out[j]["name"].(string)
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return ok200(w, Map{"object": "list", "data": out})
}
