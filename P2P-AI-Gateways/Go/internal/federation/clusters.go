package federation

// clusters.go -- pure cluster validation, monitor-role route allow-list, member software kind,
// and 24h rolling reliability window (moved from package gateway federation_hub_clusters.go by
// ADR-051 R-3, PRC-F-28d, 2026-12-26; no behaviour change).
//
// Security controls:
//   - NIST AC-6 / AC-3 / CWE-269: MonitorRoute is an exact GET allow-list.
//   - CWE-20 / CWE-636 / CWE-770: strict cluster regexes, admin label checks, HubMaxClusters cap,
//     duplicate refusal.
//
// Dependencies: standard library only.

import (
	"regexp"
	"strings"
	"time"
)

const (
	// HubMaxClusters bounds the clusters of one hub (CWE-770).
	HubMaxClusters = 64
	// HubRelHours is the reliability window in hours (federation-design.md 9.4).
	HubRelHours = 24
	// HubOpenClusterLabel is the label of the open-joining cluster when the hub creates it.
	HubOpenClusterLabel = "Volunteers - open joining"
)

var (
	// HubClusterRe is a cluster name.
	HubClusterRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// HubClusterPathRe is PATCH and DELETE /v1/admin/federation/clusters/{name}.
	HubClusterPathRe = regexp.MustCompile(`^/v1/admin/federation/clusters/([a-z0-9][a-z0-9-]{0,31})$`)
)

// MonitorRoute reports whether a key of role `monitor` may make this request: GET on exactly
// the hub status, members list, clusters list, and placement view.
func MonitorRoute(method, path string) bool {
	if method != "GET" {
		return false
	}
	switch path {
	case "/v1/admin/federation/hub", "/v1/admin/federation/members", "/v1/admin/federation/clusters",
		"/v1/admin/federation/placement":
		return true
	}
	return false
}

// HubCluster is one cluster as the members file keeps it.
type HubCluster struct {
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
}

// HubRelBucket counts one hour of a member's federated outcomes.
type HubRelBucket struct {
	hour     int64
	ok, fail int64
}

// HubRel is a member's outcomes over the last HubRelHours hours, one bucket per hour.
type HubRel [HubRelHours]HubRelBucket

// Add counts one outcome at now (ok = answer, !ok = member fault).
func (r *HubRel) Add(now time.Time, ok bool) {
	h := now.Unix() / 3600
	b := &r[h%HubRelHours]
	if b.hour != h {
		*b = HubRelBucket{hour: h}
	}
	if ok {
		b.ok++
	} else {
		b.fail++
	}
}

// Value returns (ok + 1) / (ok + fail + 2) over the last HubRelHours hours (0.5 with no data).
func (r *HubRel) Value(now time.Time) float64 {
	h := now.Unix() / 3600
	var ok, fail int64
	for _, b := range r {
		if b.hour > h-HubRelHours && b.hour <= h {
			ok, fail = ok+b.ok, fail+b.fail
		}
	}
	return float64(ok+1) / float64(ok+fail+2)
}

// HubKind returns the display kind of a member from its software string.
func HubKind(software string) string {
	switch {
	case strings.HasPrefix(software, "p2p-gateway-go"):
		return "go"
	case strings.HasPrefix(software, "p2p-decentralized-gateway"):
		return "decentralized"
	}
	return "unknown"
}

// ValidClusters checks the clusters of a members file and returns them by name.
func ValidClusters(list []HubCluster) (map[string]HubCluster, bool) {
	out := map[string]HubCluster{}
	if len(list) > HubMaxClusters {
		return nil, false
	}
	for _, c := range list {
		if !HubClusterRe.MatchString(c.Name) || !HubLabelRe.MatchString(c.Label) || len(c.CreatedBy) > 64 || out[c.Name].Name != "" {
			return nil, false
		}
		out[c.Name] = c
	}
	return out, true
}
