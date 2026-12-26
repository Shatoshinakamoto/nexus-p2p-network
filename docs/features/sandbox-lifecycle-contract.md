# Sandbox lifecycle contract

This contract is the provider-neutral control plane for A-2/A-3/A-6 sandbox requests. It is
implemented by `P2P-AI-Gateways/Go/internal/gateway/sandbox_lifecycle.go` and is deliberately
usable without Docker or Podman installed. A backend adapter may execute accepted operations,
but it must not bypass these checks.

## Lifecycle

1. `Create` validates a tenant-bound session, template, rootless policy, bounded egress allow-list,
   and a bearer capability token. The token is stored only as a SHA-256 digest.
2. `Exec` accepts a bounded argv and relative working directory for an adapter. The control plane
   never invokes a host shell; an adapter must run inside the selected rootless sandbox.
3. `PutFile`/`ReadFile` provide bounded workspace files. Paths are relative, normalized, and reject
   traversal, absolute paths, NULs, and duplicate separators.
4. `AuthorizeEgress` is deny-by-default. Network access requires both `allow_network=true` and an
   exact hostname (and optional port) in the request allow-list. Loopback, private, link-local,
   multicast, unspecified, metadata, wildcard, and local-domain targets are rejected.
5. `Snapshot` creates a deterministic digest over sorted workspace paths and content. The snapshot
   identifier is an opaque digest prefix and never includes the capability token.
6. `Destroy` clears files and egress rules and transitions the session to `destroyed`; every later
   operation is denied.

## UI/MCP routing requirements

- The UI should show `Peer`, `Local`, or `Hybrid` execution before submitting a request and show
  the selected provider, template, egress policy, and whether a webview proxy is enabled.
- MCP tools must carry the same `session_id`, `tenant_id`, and capability token. A peer never gets
  the user's host MCP tools implicitly; local tools require an explicit local route and the same
  containment policy.
- A web preview is a capability-scoped gateway proxy. Raw peer host ports are not part of this
  contract, so a provider cannot accidentally expose a listener to the public network.

## Backend adapter checklist

- run rootless (Podman, Docker rootless, bubblewrap, or a microVM for kernel work);
- apply the provider host budget and low-priority background scheduling (CCR-1/CCR-5);
- use an explicit writable workspace and read-only source mounts;
- keep kernel-patch and OS-image testing in the `kernel-microvm` lane with network disabled;
- return bounded output and signed receipts containing the session, tenant, policy, and artifact
  digest; never return host paths, daemon sockets, or raw peer addresses.
