package composebroker

// space_packages.go -- the allow-listed way out for package installs (plan row PSB-10).
//
// Purpose: a workspace has no internet. When the provider names its package proxy (P2P_COMPOSE_SPACES_PACKAGES) and the
// owner asks for it ("packages": true), the broker joins that one proxy to the workspace's own private network. The
// workspace can then fetch packages from the registries on the proxy's allow-list, and reach nothing else.
//
// Inputs / trust boundaries: the container name comes from the provider; what the engine says about that container is
// checked before every use. Traffic inside the network comes from a stranger's program and is judged by the proxy
// (internal/egress), not here.
//
// SECURITY controls (NIST SC-7, AC-4, AC-6):
//   - Off unless the provider names the proxy (CM-7); the owner asks per workspace.
//   - Only a running container with the label below and without a workspace label is ever connected, so no image from
//     a stranger can pose as the proxy (CWE-345): the broker names every workspace container itself.
//   - The network stays internal and without a host address; the proxy is the only other member. Such a workspace
//     cannot be joined by another, so one proxy never links two workspaces (CWE-441, CWE-668).
//
// Dependencies: Go standard library only.

import (
	"context"
	"strings"
)

const (
	packagesAlias = "p2p-packages"             // the proxy's name inside a workspace's network
	packagesURL   = "http://p2p-packages:3128" // p2pegress's default port
	packagesLabel = "io.p2p-ai.spaces-egress"  // set on the proxy's service by compose.spaces-packages.yml
)

// packagesEnv points the usual package tools at the proxy. The owner's own variables come after and may replace them;
// that cannot open another way out, because the network has none.
func packagesEnv() []string {
	return []string{"HTTP_PROXY=" + packagesURL, "HTTPS_PROXY=" + packagesURL, "http_proxy=" + packagesURL,
		"https_proxy=" + packagesURL, "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1"}
}

// packagesProxy returns the engine id of the provider's package proxy, if it is configured, running and marked.
func (m *Spaces) packagesProxy(ctx context.Context) (string, bool) {
	name := m.Cfg.Packages
	if name == "" || strings.HasPrefix(name, spacePrefix) {
		return "", false
	}
	c, err := m.R.Eng.InspectContainer(ctx, name, false)
	if err != nil || c.State.Status != "running" || c.Config.Labels[packagesLabel] != "1" || c.Config.Labels[SpaceKey] != "" {
		return "", false
	}
	return c.ID, c.ID != ""
}

// removeNetwork removes a workspace's network. The proxy may still be a member, and the engine keeps a network with
// members; the workspace's own containers are gone by now.
func (m *Spaces) removeNetwork(ctx context.Context, id string) error {
	if info, err := m.R.Eng.InspectNetwork(ctx, id); err == nil {
		for member := range info.Containers {
			if err := m.R.Eng.DisconnectNetwork(ctx, id, member); err != nil {
				m.R.Logf("spaces: a network kept a member")
			}
		}
	}
	return m.R.Eng.RemoveNetwork(ctx, id)
}
