/**
 * pages/Usage.tsx -- the gateway's Usage page (B4 of the tool-triage plan, 2026-12-12; docs/features/usage-page.md).
 *
 * Purpose: what this gateway was used for and what the network saved, at a glance: this month's input and output
 * tokens over every key (KPI tiles, ideas from ccusage / OmniRoute), a year of daily use as a calendar heatmap, the
 * week's top models and keys, and the tokens-saved ledger (NEXUS packing and the gateway's tool-output reducers).
 * Counted in tokens, never money: the network has no prices, so the page shows no cost, and cached prompt tokens say
 * "not measured" until nodes report them, rather than a made-up zero.
 *
 * Trust boundary: everything comes from this gateway's admin API through Rust (core usage.rs), which holds the admin
 * key, cleans and cuts every string and caps every list. Key ids and model names are rendered as React text only
 * (CWE-79). NEXUS savings are what the nodes reported and are labelled so.
 * Security: read-only; the admin key never reaches the webview (CWE-522). Drawing uses SVG attributes and Tailwind
 * classes only, no inline style, so the CSP needs no 'unsafe-inline' (ASVS V14.4). Refresh is opt-in, 5 s apart.
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts, view.ts, usage.ts and Gateway.tsx's shared helpers.
 */
import * as ipc from "../ipc.ts";
import { compact } from "../view.ts";
import { byMonth, heatmap, percent, utcDate, type Heat } from "../usage.ts";
import { Panel } from "../components/ui/index.tsx";
import { DualLedgerCard } from "../components/DualLedgerCard.tsx";
import { Controls, NO_DIR, Stat, useRead } from "./Gateway.tsx";

/** Fill class per level: level 0 is the empty well, 1..4 one hue from light to full (a sequential scale). */
const LEVEL_FILL = ["fill-well", "fill-accent/25", "fill-accent/50", "fill-accent/75", "fill-accent"] as const;
const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/**
 * A year of daily tokens as a calendar heatmap: one column per week, one row per UTC weekday. Each cell has a hover
 * title with its date and numbers; a Less-to-More key explains the levels; the per-month numbers are in a table for
 * screen readers (the cells alone would be 365 table rows).
 */
function YearHeatmap({ heat, days }: { heat: Heat; days: ipc.Usage["days"] }) {
  const cell = 11, gap = 2, left = 28, top = 16;
  const W = left + Math.max(1, heat.cols) * (cell + gap), H = top + 7 * (cell + gap);
  const months = byMonth(days);
  return (
    <figure className="m-0 flex flex-col gap-2">
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${W} ${H}`} width={W * 1.25} height={H * 1.25} role="img"
          aria-label={`Tokens per day, last ${days.length} days: ${compact(heat.total)} tokens on ${heat.activeDays} active days`}>
          {heat.months.map((m) => (
            <text key={`${m.col}-${m.label}`} x={left + m.col * (cell + gap)} y={10} className="fill-muted text-[9px]">{m.label}</text>
          ))}
          {[1, 3, 5].map((r) => (
            <text key={r} x={0} y={top + r * (cell + gap) + cell - 2} className="fill-muted text-[9px]">{DAY_NAMES[r]}</text>
          ))}
          {heat.cells.map((c) => (
            <rect key={c.day.start} x={left + c.col * (cell + gap)} y={top + c.row * (cell + gap)} width={cell} height={cell} rx={2}
              className={`${LEVEL_FILL[c.level]} stroke-line hover:stroke-fg`} strokeWidth={c.level === 0 ? 0.5 : 0}>
              <title>{`${utcDate(c.day.start)} (UTC): ${c.day.tokens} tokens, ${c.day.requests} requests`}</title>
            </rect>
          ))}
        </svg>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span>{`${compact(heat.total)} tokens on ${heat.activeDays} active day(s); busiest day ${compact(heat.max)}.`}</span>
        <span className="flex items-center gap-1" aria-hidden="true">
          Less
          <svg width={5 * 14} height={12} viewBox={`0 0 ${5 * 14} 12`}>
            {LEVEL_FILL.map((f, i) => <rect key={f} x={i * 14} y={0} width={12} height={12} rx={2} className={`${f} stroke-line`} strokeWidth={i === 0 ? 0.5 : 0} />)}
          </svg>
          More
        </span>
      </div>
      {/* sr-only on a wrapper: a <table> ignores the 1 px height and would still make the page taller. */}
      <div className="sr-only"><table>
        <caption>Tokens per month (UTC)</caption>
        <thead><tr><th>Month</th><th>Tokens</th><th>Requests</th><th>Active days</th></tr></thead>
        <tbody>{months.map((m) => <tr key={m.month}><td>{m.month}</td><td>{m.tokens}</td><td>{m.requests}</td><td>{m.activeDays}</td></tr>)}</tbody>
      </table></div>
    </figure>
  );
}

/** A ranked list with a share bar per row (one hue, so no legend); names are text, numbers compact. */
function Ranked({ rows, empty }: { rows: { name: string; value: number; title?: string }[]; empty: string }) {
  if (rows.length === 0) return <p className="m-0 text-[13px] text-muted">{empty}</p>;
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ol className="m-0 flex list-none flex-col gap-2 p-0 text-[13px]">
      {rows.map((r) => (
        <li key={r.name} className="flex flex-col gap-1" title={r.title}>
          <span className="flex justify-between gap-3"><span className="min-w-0 truncate font-mono text-xs">{r.name}</span><span>{compact(r.value)}</span></span>
          <svg viewBox="0 0 100 4" preserveAspectRatio="none" className="h-1 w-full" aria-hidden="true">
            <rect x={0} y={0} width={100} height={4} rx={2} className="fill-well" />
            {r.value > 0 && <rect x={0} y={0} width={Math.max(2, (r.value / max) * 100)} height={4} rx={2} className="fill-accent" />}
          </svg>
        </li>
      ))}
    </ol>
  );
}

export function UsagePage() {
  const { dir, value: u, load, auto, setAuto } = useRead(ipc.gatewayUsage);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const heat = u ? heatmap(u.days) : null;
  const m = u?.month;
  const s = u?.saved;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="m-0 text-[13px] text-muted">Counted in tokens, not money: the network has no prices, so nothing here is a bill.</p>
        <Controls auto={auto} setAuto={setAuto} load={load} />
      </div>
      {u && m && s && heat && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label={`Input tokens, ${m.period}`} value={compact(m.prompt_tokens)} sub="prompt tokens, every key" />
            <Stat label={`Output tokens, ${m.period}`} value={compact(m.completion_tokens)} sub={`${percent(m.completion_tokens, m.prompt_tokens + m.completion_tokens)} of all tokens`} />
            <Stat label="Cached input tokens" value={u.cached_prompt_tokens === null ? "not measured" : compact(u.cached_prompt_tokens)}
              sub={u.cached_prompt_tokens === null ? "no node reports cache hits yet" : "prompt tokens served from a cache"} />
            <Stat label={`Requests, ${m.period}`} value={compact(m.requests)} sub={`${m.keys_used} key(s) used`} />
            <Stat label={`Tokens saved, ${s.period}`} value={compact(s.tokens_saved)} sub="NEXUS packing + tool output (estimate)" />
          </div>
          <Panel title="Activity, last year"
            note={`Tokens per UTC day, oldest on the left, one column per week. Hover a square for its date and numbers.${u.days_replica_only ? " This gateway replica's days only (they are not shared between replicas)." : ""}`}>
            <YearHeatmap heat={heat} days={u.days} />
          </Panel>
          <div className="flex flex-wrap gap-5">
            <Panel title="Top models, 7 days" className="min-w-[240px] flex-[1_1_260px]">
              <Ranked rows={u.week_models.map((x) => ({ name: x.model, value: x.tokens }))} empty="No use in the last 7 days." />
            </Panel>
            <Panel title="Heaviest keys, 7 days" className="min-w-[240px] flex-[1_1_260px]">
              <Ranked rows={u.week_keys.map((x) => ({ name: x.key_id, value: x.tokens }))} empty="No use in the last 7 days." />
            </Panel>
          </div>
          <Panel title={`Tokens saved, ${s.period}`}
            note="Tokens that never had to be sent to a model. NEXUS numbers are what the NEXUS nodes reported; tool output is bytes the gateway's reducers removed, divided by four (an estimate). This gateway replica's memory since it last started.">
            <div className="flex flex-wrap gap-3">
              <Stat label="NEXUS prompt packing" value={compact(s.nexus_tokens_saved)}
                sub={s.nexus_tokens_original > 0 ? `${percent(s.nexus_tokens_saved, s.nexus_tokens_original)} of ${compact(s.nexus_tokens_original)} prompt tokens` : "no NEXUS node answered this month"} />
              <Stat label="Tool output reducers" value={`~${compact(s.tool_output_tokens_saved_est)}`}
                sub={s.tool_output_bytes_saved > 0 ? `${compact(s.tool_output_bytes_saved)} bytes kept out of agent runs` : "none yet; Gateway settings: GATEWAY_TOOL_OUTPUT_REDUCERS"} />
            </div>
            {s.top_keys.length > 0 && (
              <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
                <table className="w-full min-w-[520px] border-collapse text-[13px]">
                  <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
                    <th className="px-4 py-2.5">Key</th><th className="px-4 py-2.5">NEXUS</th><th className="px-4 py-2.5">Tool output (est.)</th><th className="px-4 py-2.5">Saved</th>
                  </tr></thead>
                  <tbody>
                    {s.top_keys.map((k) => (
                      <tr key={k.key_id} className="border-t border-line">
                        <td className="px-4 py-2.5 font-mono text-xs">{k.key_id}</td>
                        <td className="px-4 py-2.5">{compact(k.nexus_tokens_saved)}</td>
                        <td className="px-4 py-2.5">{`~${compact(k.tool_output_tokens_saved_est)}`}</td>
                        <td className="px-4 py-2.5 font-semibold">{compact(k.tokens_saved)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}
      <DualLedgerCard />
    </>
  );
}
