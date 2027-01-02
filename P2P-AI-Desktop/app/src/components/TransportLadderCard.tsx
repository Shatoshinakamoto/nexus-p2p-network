/**
 * components/TransportLadderCard.tsx -- P2P-NEXT-NET-03 transport-ladder health view.
 * Renders React text nodes only (CWE-79) with zero polling timers (CCR-5).
 */
import { normalizeTransportLadder, type TransportLadderSummary } from "../transportLadder.ts";
import { Badge, Panel } from "./ui/index.tsx";

const DEFAULT_SAMPLE: TransportLadderSummary = normalizeTransportLadder({
  ordered: [
    { name: "lan_mdns_dev_mesh", priority: 1, healthy: true, latency_ms: 2 },
    { name: "nexus_quic_stun", priority: 2, healthy: true, latency_ms: 18 },
    { name: "webrtc_ice_stun", priority: 3, healthy: true, latency_ms: 24 },
    { name: "central_opt_in_dir", priority: 4, healthy: false, latency_ms: 0, last_error: "not configured" },
  ],
});

export function TransportLadderCard({ ladder }: { ladder?: unknown }) {
  const summary = ladder === undefined ? DEFAULT_SAMPLE : normalizeTransportLadder(ladder);
  const tone = summary.total_count === 0 ? "muted" : summary.degraded ? "warn" : "ok";

  return (
    <Panel
      title="Transport ladder health (P2P-NEXT-NET-03)"
      note="Ordered fallback transports from GET /v1/admin/mesh/discovery. Failed transports are marked explicitly."
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <Badge round tone={tone}>
          {summary.degraded ? "Degraded" : "Healthy"} ({summary.healthy_count}/{summary.total_count})
        </Badge>
        <span className="text-muted">
          Active: <span className="font-mono text-xs">{summary.active_transport || "none"}</span>
        </span>
      </div>
      {summary.ordered.length === 0 ? (
        <p className="m-0 text-xs text-muted">No transport probes reported yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="text-muted">
              <tr>
                <th className="pr-3 font-normal">Priority</th>
                <th className="pr-3 font-normal">Transport</th>
                <th className="pr-3 font-normal">Status</th>
                <th className="pr-3 font-normal">Latency</th>
                <th className="font-normal">Detail</th>
              </tr>
            </thead>
            <tbody>
              {summary.ordered.map((p) => (
                <tr key={p.name} className="border-t border-line">
                  <td className="py-1.5 pr-3 font-mono text-xs">{p.priority}</td>
                  <td className="py-1.5 pr-3 font-mono text-xs">{p.name}</td>
                  <td className="py-1.5 pr-3">
                    <Badge round tone={p.healthy ? "ok" : "err"}>
                      {p.healthy ? "Healthy" : "Failed"}
                    </Badge>
                  </td>
                  <td className="py-1.5 pr-3 text-xs">{p.healthy ? `${p.latency_ms} ms` : "-"}</td>
                  <td className="py-1.5 text-xs text-muted">{p.last_error || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
