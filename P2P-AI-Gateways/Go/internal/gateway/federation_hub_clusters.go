package gateway

// federation_hub_clusters.go -- clusters, the read-only monitor key role and the member facts the
// Federation Hub site shows (platform roadmap slice 7e, docs/features/federation-design.md 9.2 and 9.5).
//
// Purpose: the decentralized web frontend is the Federation Hub (maintainer decision 2026-11-12).
// Its server reads the hub with a key of the new role `monitor` and its web admin groups member
// gateways into clusters. This file holds:
//   - monitorRoute: the four GET routes a monitor key may call; every other route refuses it;
//   - clusters: named groups of direct members, saved in the members file, with the admin routes
//     GET/POST /v1/admin/federation/clusters, PATCH/DELETE /v1/admin/federation/clusters/{name}
//     and POST /v1/admin/federation/members/cluster; members that join by open joining go into
//     the cluster GATEWAY_FEDERATION_HUB_OPEN_CLUSTER (default "volunteers");
//   - member facts for the extended members list: reliability over the last 24 hours, kind, and
//     the gateway count and depth (1 and 0 until nested hubs, slice 7g, report their own).
//
// Inputs / trust boundaries: admin request bodies (admin key, already checked by the caller) and
// the hub's own counters. Clusters label and filter; they never change a member's trust.
//
// Security controls:
//   - NIST AC-6, AC-3, CWE-269: a monitor key reads four routes and nothing else, enforced in
//     Gateway.auth before any handler, so a new route cannot forget the check (deny by default).
//   - CWE-20, CWE-117: cluster names match ^[a-z0-9][a-z0-9-]{0,31}$, labels the admin label
//     pattern; unknown body fields are refused; at most 64 clusters (CWE-770).
//   - CWE-636: an invalid cluster record or a member in an unknown cluster stops start-up.
//   - NIST AU-2, AU-12: every cluster change is audit-logged with the admin key id.
//
// Dependencies: Go standard library only.

import (
	"math"
	"sort"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

const (
	// hubMaxClusters bounds the clusters of one hub (CWE-770).
	hubMaxClusters = federation.HubMaxClusters
	// hubRelHours is the reliability window in hours (federation-design.md 9.4).
	hubRelHours = federation.HubRelHours
	// hubOpenClusterLabel is the label of the open-joining cluster when the hub creates it.
	hubOpenClusterLabel = federation.HubOpenClusterLabel
)

var (
	// hubClusterRe is a cluster name.
	hubClusterRe = federation.HubClusterRe
	// hubClusterPathRe is PATCH and DELETE /v1/admin/federation/clusters/{name}.
	hubClusterPathRe = federation.HubClusterPathRe
)

// monitorRoute reports whether a key of role `monitor` may make this request (forwarded to internal/federation).
var monitorRoute = federation.MonitorRoute

// hubCluster is one cluster as the members file keeps it.
type hubCluster = federation.HubCluster

// hubRelBucket counts one hour of a member's federated outcomes.
type hubRelBucket = federation.HubRelBucket

// hubRel is a member's outcomes over the last hubRelHours hours, one bucket per hour.
type hubRel = federation.HubRel

// hubKind is the display kind of a member from its software string (forwarded to internal/federation).
var hubKind = federation.HubKind

// validClusters checks the clusters of a members file and returns them by name (forwarded to internal/federation).
var validClusters = federation.ValidClusters

// openClusterLocked returns the cluster for a member that joins by open joining, creating it
// when it does not exist yet, or "" when the setting is "none" or the cluster limit is reached
// (the member joins without a cluster; joining never fails over a label). Caller holds h.mu and
// is inside commitLocked, so a new cluster is saved with the member.
func (h *fedHub) openClusterLocked(now time.Time) string {
	name := h.g.Cfg.FederationHubOpenCluster
	if name == "" || name == "none" {
		return ""
	}
	if _, has := h.clusters[name]; !has {
		if len(h.clusters) >= hubMaxClusters {
			return ""
		}
		h.clusters[name] = hubCluster{Name: name, Label: hubOpenClusterLabel, CreatedAt: now.Unix(), CreatedBy: "open-joining"}
	}
	return name
}

// listClusters is GET /v1/admin/federation/clusters.
func (h *fedHub) listClusters() Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	members := map[string][]string{}
	for _, m := range h.members {
		if m.Cluster != "" && m.Status != "revoked" {
			members[m.Cluster] = append(members[m.Cluster], m.MemberID)
		}
	}
	out := make([]Map, 0, len(h.clusters))
	for _, c := range h.clusters {
		ids := members[c.Name]
		if ids == nil {
			ids = []string{}
		}
		sort.Strings(ids)
		out = append(out, Map{"name": c.Name, "label": c.Label, "members": ids, "created_at": c.CreatedAt,
			"open": c.Name == h.g.Cfg.FederationHubOpenCluster})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return Map{"clusters": out}
}

// onlyFields refuses a body with a field outside allowed (CWE-20).
func onlyFields(b Map, allowed ...string) *apiErr {
	for k := range b {
		found := false
		for _, a := range allowed {
			found = found || k == a
		}
		if !found {
			return newErr(400, "unknown field "+hubFieldName(k), "invalid_request")
		}
	}
	return nil
}

// createCluster is POST /v1/admin/federation/clusters {name, label}.
func (h *fedHub) createCluster(b Map, by string) (Map, *apiErr) {
	if e := onlyFields(b, "name", "label"); e != nil {
		return nil, e
	}
	name, _ := b["name"].(string)
	label, okL := b["label"].(string)
	if _, has := b["label"]; !has {
		okL = true
	}
	if !hubClusterRe.MatchString(name) || !okL || !hubLabelRe.MatchString(label) {
		return nil, newErr(400, "name must match ^[a-z0-9][a-z0-9-]{0,31}$ and label be at most 64 characters", "invalid_request")
	}
	h.mu.Lock()
	switch {
	case h.clusters[name].Name != "":
		h.mu.Unlock()
		return nil, newErr(409, "a cluster with this name exists", "conflict")
	case len(h.clusters) >= hubMaxClusters:
		h.mu.Unlock()
		return nil, newErr(409, "at most 64 clusters", "conflict")
	}
	c := hubCluster{Name: name, Label: label, CreatedAt: h.now().Unix(), CreatedBy: by}
	err := h.commitLocked(func() { h.clusters[name] = c })
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the cluster", "internal")
	}
	h.audit("cluster_created", "", Map{"cluster": name, "by": by})
	return Map{"name": name, "label": label, "members": []string{}}, nil
}

// relabelCluster is PATCH /v1/admin/federation/clusters/{name} {label}.
func (h *fedHub) relabelCluster(name string, b Map, by string) (Map, *apiErr) {
	if e := onlyFields(b, "label"); e != nil {
		return nil, e
	}
	label, okL := b["label"].(string)
	if !okL || !hubLabelRe.MatchString(label) {
		return nil, newErr(400, "label must be at most 64 characters", "invalid_request")
	}
	h.mu.Lock()
	c, has := h.clusters[name]
	if !has {
		h.mu.Unlock()
		return nil, newErr(404, "no such cluster", "not_found")
	}
	c.Label = label
	err := h.commitLocked(func() { h.clusters[name] = c })
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the cluster", "internal")
	}
	h.audit("cluster_relabelled", "", Map{"cluster": name, "by": by})
	return Map{"name": name, "label": label}, nil
}

// deleteCluster is DELETE /v1/admin/federation/clusters/{name}; only an empty cluster goes.
// Revoked members still naming it do not count; their cluster is cleared with it.
func (h *fedHub) deleteCluster(name, by string) (Map, *apiErr) {
	h.mu.Lock()
	if _, has := h.clusters[name]; !has {
		h.mu.Unlock()
		return nil, newErr(404, "no such cluster", "not_found")
	}
	for _, m := range h.members {
		if m.Cluster == name && m.Status != "revoked" {
			h.mu.Unlock()
			return nil, newErr(409, "the cluster still has members; move them first", "conflict")
		}
	}
	err := h.commitLocked(func() {
		delete(h.clusters, name)
		for id, m := range h.members {
			if m.Cluster == name {
				m.Cluster = ""
				h.members[id] = m
			}
		}
	})
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the change", "internal")
	}
	h.audit("cluster_deleted", "", Map{"cluster": name, "by": by})
	return Map{"name": name, "deleted": true}, nil
}

// moveMember is POST /v1/admin/federation/members/cluster {member_id, cluster}; "" takes the
// member out of any cluster. A revoked member cannot be moved.
func (h *fedHub) moveMember(b Map, by string) (Map, *apiErr) {
	if e := onlyFields(b, "member_id", "cluster"); e != nil {
		return nil, e
	}
	mid, _ := b["member_id"].(string)
	name, okC := b["cluster"].(string)
	if !peerIDRe.MatchString(mid) || !okC || (name != "" && !hubClusterRe.MatchString(name)) {
		return nil, newErr(400, "member_id must be 40 hex and cluster a cluster name or \"\"", "invalid_request")
	}
	h.mu.Lock()
	rec, found := h.members[mid]
	_, hasCluster := h.clusters[name]
	switch {
	case !found:
		h.mu.Unlock()
		return nil, newErr(404, "no such member", "not_found")
	case name != "" && !hasCluster:
		h.mu.Unlock()
		return nil, newErr(404, "no such cluster", "not_found")
	case rec.Status == "revoked":
		h.mu.Unlock()
		return nil, newErr(409, "member is revoked", "conflict")
	}
	rec.Cluster = name
	err := h.commitLocked(func() { h.members[mid] = rec })
	h.mu.Unlock()
	if err != nil {
		return nil, newErr(500, "could not record the change", "internal")
	}
	h.audit("member_moved", mid, Map{"cluster": name, "by": by})
	return Map{"member_id": mid, "cluster": name}, nil
}

// memberFacts are the 7e fields of the extended members list for member m. Caller holds h.mu.
func (h *fedHub) memberFactsLocked(m hubMember, now time.Time) Map {
	rel := 0.5
	if s := h.stats[m.MemberID]; s != nil {
		rel = s.rel.Value(now)
	}
	kind, gateways, depth := "unknown", 1, 0
	if l := h.links[m.MemberID]; l != nil {
		kind = hubKind(l.software)
		// Slice 7g: a nested-aware member reports its own (self-reported, bounded) facts.
		if c := l.capacity; c != nil && c.nested {
			kind, gateways, depth = c.kind, c.gateways, c.depth
		}
	}
	return Map{"cluster": m.Cluster, "kind": kind, "gateways": gateways, "depth": depth,
		"reliability": math.Round(rel*1e4) / 1e4}
}
