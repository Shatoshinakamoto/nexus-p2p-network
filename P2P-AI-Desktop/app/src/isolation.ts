/**
 * File: P2P-AI-Desktop/app/src/isolation.ts
 * Purpose: CCR-1..6 isolation, idle resource budget, and settings-parity policy for
 *          P2P-AI-Desktop (U16, MCP-ROUTE-01..02).
 * Status (read 2026-12-26): only tests import this file. No screen or command of the app applies the policy yet.
 */

export type McpRouteMode = "peer-sandbox" | "local-host" | "hybrid";
export type ContainmentBackend = "bubblewrap" | "podman" | "docker" | "vm" | "direct";

export interface P2PIsolationPolicy {
  foregroundYieldEnabled: boolean;
  keepWarmDefault: boolean;
  allowDynamicPeerScale: boolean;
  mcpRouteMode: McpRouteMode;
  containmentBackend: ContainmentBackend;
  allowUncontainedDirect: boolean;
}

export function defaultP2PIsolationPolicy(): P2PIsolationPolicy {
  return {
    foregroundYieldEnabled: true,
    keepWarmDefault: false,
    allowDynamicPeerScale: false,
    mcpRouteMode: "peer-sandbox",
    containmentBackend: "bubblewrap",
    allowUncontainedDirect: false,
  };
}

/**
 * CCR-1: Throttles background node/gateway concurrency whenever the desktop UI is focused or receiving input.
 */
export function clampBackgroundConcurrency(
  isWindowFocused: boolean,
  hasRecentInput: boolean,
  baseSlots: number,
): number {
  if (baseSlots <= 0) return 0;
  if (hasRecentInput) return 0;
  if (isWindowFocused) return Math.min(1, baseSlots);
  return baseSlots;
}

export function validateP2PIsolationPolicy(
  policy: P2PIsolationPolicy,
): { ok: true } | { ok: false; reason: string } {
  if (policy.containmentBackend === "direct" && !policy.allowUncontainedDirect) {
    return { ok: false, reason: "direct uncontained execution requires explicit opt-in" };
  }
  return { ok: true };
}
