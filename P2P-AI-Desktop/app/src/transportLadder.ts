/**
 * transportLadder.ts -- Pure types & summary helper for P2P-NEXT-NET-03
 * transport-ladder health returned by GET/POST /v1/admin/mesh/discovery.
 */

export interface TransportProbeView {
  name: string;
  priority: number;
  healthy: boolean;
  latency_ms: number;
  last_error?: string;
}

export interface TransportLadderSummary {
  active_transport: string;
  healthy_count: number;
  total_count: number;
  degraded: boolean;
  ordered: TransportProbeView[];
}

export function normalizeTransportLadder(raw: unknown): TransportLadderSummary {
  if (!raw || typeof raw !== "object") {
    return {
      active_transport: "",
      healthy_count: 0,
      total_count: 0,
      degraded: true,
      ordered: [],
    };
  }
  const obj = raw as Record<string, unknown>;
  const list = Array.isArray(obj.ordered ?? obj.Ordered) ? (obj.ordered ?? obj.Ordered) as unknown[] : [];
  const ordered: TransportProbeView[] = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const p = item as Record<string, unknown>;
    const name = String(p.name ?? p.Name ?? "").slice(0, 80);
    if (!name) continue;
    ordered.push({
      name,
      priority: Number.isFinite(Number(p.priority ?? p.Priority)) ? Number(p.priority ?? p.Priority) : 999,
      healthy: Boolean(p.healthy ?? p.Healthy),
      latency_ms: Number.isFinite(Number(p.latency_ms ?? p.LatencyMs)) ? Number(p.latency_ms ?? p.LatencyMs) : 0,
      last_error: p.last_error || p.LastError ? String(p.last_error ?? p.LastError).slice(0, 160) : undefined,
    });
  }
  ordered.sort((a, b) => a.priority - b.priority);
  const healthyCount = ordered.filter((p) => p.healthy).length;
  const active = ordered.find((p) => p.healthy)?.name ?? "";
  return {
    active_transport: active,
    healthy_count: healthyCount,
    total_count: ordered.length,
    degraded: ordered.length === 0 || healthyCount < ordered.length,
    ordered,
  };
}
