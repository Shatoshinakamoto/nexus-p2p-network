// cluster.go — ADR-051 R-3 leaf: Cluster tier definition and parser.
//
// Security controls:
//   - CWE-20: allow-listed cluster names, strictly ascending non-negative MinGB,
//     unique names, and reserved "distributed" name refused.
//
// Dependencies: Go standard library only.
package registry

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Cluster defines a VRAM tier for routing.
type Cluster struct {
	Name  string
	MinGB float64
}

var clusterNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ParseClusters parses "name:minvram,..." ; apex>=0 overrides the last cluster's minimum.
func ParseClusters(spec string, apex float64) ([]Cluster, error) {
	var out []Cluster
	for _, raw := range strings.Split(spec, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		name, v, _ := strings.Cut(part, ":")
		name = strings.TrimSpace(name)
		if !clusterNameRe.MatchString(name) {
			return nil, fmt.Errorf("invalid cluster name %q", name)
		}
		n := 0.0
		if v != "" {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || f < 0 {
				return nil, fmt.Errorf("invalid cluster vram in %q", part)
			}
			n = f
		}
		out = append(out, Cluster{Name: name, MinGB: n})
	}
	if len(out) == 0 {
		return nil, errors.New("at least one cluster is required")
	}
	if apex >= 0 {
		out[len(out)-1].MinGB = apex
	}
	seen := map[string]bool{}
	for i, c := range out {
		if i > 0 && c.MinGB <= out[i-1].MinGB {
			return nil, errors.New("cluster min_vram_gb must be strictly ascending")
		}
		if seen[c.Name] || c.Name == "distributed" {
			return nil, errors.New("cluster names must be unique and not 'distributed'")
		}
		seen[c.Name] = true
	}
	return out, nil
}
