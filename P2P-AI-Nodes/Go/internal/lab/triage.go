package lab

// triage.go -- the optional model step of the lab engine (ADR-063 section 8). The engine sends the
// node's chat-only broker a short summary of the findings (counts and rule ids, never the target's
// source) and asks for a plain triage note. The model answer is untrusted text that only ever
// becomes an escaped paragraph in the report.
//
// Security: the broker is reached over its Unix socket only (no network, CWE-918); the request is
// chat JSON with no tools, URLs or files; the answer is bounded and escaped by the report writer
// (CWE-79); a failure is non-fatal (the scan still stands).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const triageMaxAnswer = 8 << 10

// modelTriage asks the broker at sock for a triage note over rep's finding summary.
func modelTriage(sock string, rep *Report) (string, error) {
	summary := findingSummary(rep)
	if summary == "" {
		return "", errors.New("no findings to triage")
	}
	msgs := []any{
		map[string]any{"role": "system", "content": "You are a security engineer. Given a summary of static-analysis " +
			"findings for the user's own code, write at most 120 words: the few findings most worth looking at first and " +
			"why. Do not invent findings. Plain text."},
		map[string]any{"role": "user", "content": summary},
	}
	body, _ := json.Marshal(map[string]any{"messages": msgs, "max_tokens": 400})

	client := &http.Client{Timeout: 150 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := client.Post("http://lab/v1/lab/chat", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", errors.New("broker unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("broker status %d", resp.StatusCode)
	}
	var out struct {
		Content string `json:"content"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, triageMaxAnswer+1024)).Decode(&out) != nil {
		return "", errors.New("broker answer invalid")
	}
	note := strings.TrimSpace(out.Content)
	if len(note) > triageMaxAnswer {
		note = note[:triageMaxAnswer]
	}
	if note == "" {
		return "", errors.New("empty answer")
	}
	return note, nil
}

// findingSummary lists each rule id with its count and worst severity. SECURITY: it never includes
// the target's source or the matched evidence, only rule ids and counts (CWE-200).
func findingSummary(rep *Report) string {
	type agg struct {
		count int
		sev   string
	}
	m := map[string]*agg{}
	for _, f := range rep.Findings {
		key := f.Source + "/" + f.RuleID
		if f.CWE != "" {
			key += " (" + f.CWE + ")"
		}
		a := m[key]
		if a == nil {
			a = &agg{sev: f.Severity}
			m[key] = a
		}
		a.count++
		if sevRank(f.Severity) < sevRank(a.sev) {
			a.sev = f.Severity
		}
	}
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if sevRank(m[keys[i]].sev) != sevRank(m[keys[j]].sev) {
			return sevRank(m[keys[i]].sev) < sevRank(m[keys[j]].sev)
		}
		return m[keys[i]].count > m[keys[j]].count
	})
	var b strings.Builder
	// Only name the file count for the native tree-scanner; an agent-driven engine (ARTEX) has none.
	if rep.ScansFileTree() {
		fmt.Fprintf(&b, "Target: %s. %d findings across %d files.\n", rep.Target, len(rep.Findings), rep.Files)
	} else {
		fmt.Fprintf(&b, "Target: %s. %d findings.\n", rep.Target, len(rep.Findings))
	}
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %d (%s)\n", k, m[k].count, m[k].sev)
	}
	// The tool plan tells the model what was NOT checked, so it does not read silence as safety. Plan text is
	// engine-generated (tool ids and fixed reasons), never target content.
	if rep.Plan != nil {
		var ran, skipped []string
		for _, it := range rep.Plan.Items {
			if it.Run {
				ran = append(ran, it.ID)
			} else if !strings.HasPrefix(it.Reason, "planned:") {
				skipped = append(skipped, it.ID+" ("+it.Reason+")")
			}
		}
		fmt.Fprintf(&b, "Tools run: %s.\n", strings.Join(ran, ", "))
		if len(skipped) > 0 {
			fmt.Fprintf(&b, "Not run: %s.\n", strings.Join(skipped, "; "))
		}
	}
	return b.String()
}
