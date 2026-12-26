/**
 * pages/Insight.tsx -- redesign R2, slice 3: Why this node? (G-4), Agent runs (G-5), Missions (G-8), Federation (G-13), Gateway settings
 * (G-14) and Experimental (G-16) of docs/restructure/desktop-visibility-and-redesign.md.
 *
 * Trust boundary: everything comes from this gateway's admin API through Rust (core insight.rs), which holds the admin
 * key, cuts every string and caps every list. Node names, member labels and mission goals are other people's text;
 * they are rendered as React text only (CWE-79). What the operator types here (a model name, a trust level, proposed
 * settings) is checked again in Rust before anything is sent (CWE-20).
 * Federation (admin port step 3) also changes things: approve, revoke and move member gateways, make and delete
 * clusters, make and revoke join tokens, and leave a hub. Each asks first (NIST AC-3), revoking and leaving in red;
 * Rust checks every value with the gateway's own patterns (CWE-20). A new join token goes from Rust straight into a
 * new owner-only file the operator names and never reaches this page (CWE-522).
 * Missions and Experimental (admin port step 4): pause, resume and stop a mission, read its completion dossier,
 * switch every mission off or on, and pause or resume idle evaluations ("auto-train", admin-only as Pheonix set).
 * Each change asks first (NIST AC-3), stopping and switching off in red; Rust allows only those actions (CWE-20).
 * Security: the other pages are read-only, with one exception. The scheduler explanation and the settings check are dry runs that
 * reserve and save nothing. "Save to this setup" writes the setup folder's gateway-settings.env, and only after the
 * gateway accepts the whole merged set; Rust refuses secret, Compose-managed and unsafe values (CWE-522, CWE-693, CWE-74)
 * and writes the file atomically (CWE-367). Nothing changes on the running gateway until the operator presses Start.
 * Automatic refresh is opt-in, 5 s apart, and stops when the page closes (CWE-400).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts, view.ts and the shared helpers of Gateway.tsx.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { compact, localTime } from "../view.ts";
import { Badge, Button, Field, Panel, Select, TextInput } from "../components/ui/index.tsx";
import { modelChoices, putSettings, settingChoices, settingValues, suggestFileName } from "../easy.ts";
import { useModels } from "../useModels.ts";
import { ComboInput, PathInput } from "../components/ui/pickers.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";
import { Controls, jobTone, NO_DIR, Stat, useRead } from "./Gateway.tsx";

const TH = "px-4 py-2.5";
const TD = "px-4 py-2.5";

/** Minimum table widths as whole class names, so Tailwind's scanner finds them (it cannot see built strings). */
const MIN_W = { 560: "min-w-[560px]", 640: "min-w-[640px]", 760: "min-w-[760px]", 860: "min-w-[860px]", 900: "min-w-[900px]" } as const;

/** A table that bleeds to the panel edges and scrolls sideways on a narrow window. */
function Table({ min, head, children }: { min: keyof typeof MIN_W; head: string[]; children: ReactNode }) {
  return (
    <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
      <table className={`w-full border-collapse text-[13px] ${MIN_W[min]}`}>
        <thead><tr className="bg-well text-left text-xs font-semibold text-muted">{head.map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------- G-4

/** The six score parts, in the gateway's order, with what each one rewards. */
const PARTS: [keyof ipc.Candidate, string, string][] = [
  ["affinity", "Model loaded", "the model is already in the node's memory"],
  ["headroom", "Free memory", "memory left after loading"],
  ["queue", "Queue", "fewer requests already running"],
  ["speed", "Speed", "measured tokens per second"],
  ["health", "Health", "few recent failures"],
  ["latency", "Start time", "how fast the node starts answering"],
];

export function ExplainPage() {
  const app = useApp();
  const dir = app.dir.trim();
  const [model, setModel] = useState("");
  const [trust, setTrust] = useState("");
  const [busy, setBusy] = useState(false);
  const [e, setE] = useState<ipc.Explain | null>(null);
  const { sources, load: loadModels } = useModels(dir, true);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;

  async function ask() {
    setBusy(true);
    const r = await ipc.gatewayExplain(dir, model.trim(), trust);
    setBusy(false);
    if (!r.ok) { app.fail(r.error); return; }
    setE(r.value);
  }

  return (
    <>
      <Panel title="Ask the scheduler" note="A dry run: the gateway works out where a request for this model would go right now, and reserves nothing.">
        <form className="flex flex-wrap items-end gap-2" onSubmit={(ev) => { ev.preventDefault(); void ask(); }}>
          <Field label="Model" hint="The model name as a request would send it, for example qwen2.5:7b." className="min-w-[240px] flex-1">
            <ComboInput value={model} maxLength={200} placeholder="qwen2.5:7b" choices={modelChoices(sources)} onOpen={loadModels} onChange={setModel} />
          </Field>
          <Field label="Request needs" hint="Explain for a request that needs this trust level; nodes below it are listed with the reason." className="w-[200px]">
            <Select value={trust} onChange={(x) => setTrust(x.target.value)}>
              <option value="">any node</option><option value="public">public or better</option>
              <option value="trusted">trusted or better</option><option value="private">private only</option>
            </Select>
          </Field>
          <Button type="submit" variant="primary" disabled={busy || !model.trim()}>{busy ? "Asking" : "Explain"}</Button>
        </form>
      </Panel>
      {e && (
        <>
          <Panel title={`Candidates for ${e.model}`} note={`Needs about ${e.need_gb} GB. Tried in this order: ${e.order || "tier, then score"}. Hover a score part for what it rewards.`}>
            {e.candidates.length === 0 ? <p className="m-0 text-[13px] text-muted">{e.excluded.length ? "No node can take this model now; see the reasons below." : "No node is registered with this gateway yet, so nothing can take this model."}</p> : (
              <Table min={860} head={["#", "Node", "State", "Score", ...PARTS.map((p) => p[1]), "After loading"]}>
                {e.candidates.map((c, i) => (
                  <tr key={`${c.node}-${i}`} className="border-t border-line">
                    <td className={`${TD} text-muted`}>{i + 1}</td>
                    <td className={`${TD} font-medium`} title={`tier ${c.cluster}, ${c.inflight} in flight, ${c.tokens_per_s} tokens/s`}>{c.node}</td>
                    <td className={TD}><Badge round tone={c.state === "ready" ? "ok" : c.state === "busy" ? "info" : "warn"}>{c.state}</Badge></td>
                    <td className={`${TD} font-semibold`}>{c.score}</td>
                    {PARTS.map(([k, label, why]) => <td key={k} className={`${TD} text-muted`} title={`${label}: ${why}`}>{String(c[k])}</td>)}
                    <td className={`${TD} text-muted`}>{c.resident ? "already loaded" : `${c.free_after_gb} GB free`}{c.evicts.length ? `, unloads ${c.evicts.join(", ")}` : ""}</td>
                  </tr>
                ))}
              </Table>
            )}
          </Panel>
          <Panel title="Left out" note="Every node the scheduler did not consider, with its reason.">
            {e.excluded.length === 0 ? <p className="m-0 text-[13px] text-muted">No node was left out.</p> : (
              <Table min={560} head={["Node", "Tier", "Trust", "Reason"]}>
                {e.excluded.map((x, i) => (
                  <tr key={`${x.node}-${i}`} className="border-t border-line">
                    <td className={`${TD} font-medium`}>{x.node}</td><td className={`${TD} text-muted`}>{x.cluster}</td>
                    <td className={`${TD} text-muted`}>{x.trust}</td><td className={TD}>{x.reason}</td>
                  </tr>
                ))}
              </Table>
            )}
          </Panel>
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------- G-5

/** Badge tone for an agent run state. */
function runTone(state: string): "ok" | "warn" | "err" | "info" | "muted" {
  if (state === "completed") return "ok";
  if (state === "failed") return "err";
  if (state === "running") return "info";
  if (state === "queued" || state === "cancelled") return "warn";
  return "muted";
}

export function AgentRunsPage() {
  const { dir, value: a, load, auto, setAuto } = useRead(ipc.gatewayAgentRuns);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  if (a && !a.enabled) {
    return <Panel title="Agent runs are off" note="Agent runs are not enabled on this gateway, or the gateway is older than this page (it needs the Go gateway from 2026-11-17)." />;
  }
  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {a && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label="Runs kept" value={String(a.runs.length)} sub={a.states.map((s) => `${s.n} ${s.name}`).join(", ") || "none yet"} />
            <Stat label="Waiting for approval" value={String(a.waiting_approval)} sub="a person must allow a tool call" />
            <Stat label="Tokens" value={compact(a.runs.reduce((n, r) => n + r.tokens, 0))} sub="of the runs shown" />
          </div>
          <Panel title="Runs" note="Newest first, from every key. Summaries only: the gateway sends no prompt, result or tool argument here.">
            {a.runs.length === 0 ? <p className="m-0 text-[13px] text-muted">No agent run yet.</p> : (
              <Table min={900} head={["Run", "State", "Model", "Steps", "Tool calls", "Tokens", "Key", "Started"]}>
                {a.runs.map((r) => (
                  <tr key={r.id} className="border-t border-line align-top">
                    <td className={`${TD} font-mono text-xs`} title={`project ${r.project_id}; tools: ${r.tools.join(", ") || "none"}`}>{r.id}</td>
                    <td className={TD}>
                      <Badge round tone={runTone(r.state)}>{r.state}</Badge>
                      {r.waiting_tool && <div className="mt-1"><Badge round tone="warn">{`approve ${r.waiting_tool}?`}</Badge></div>}
                      {r.error && <div className="mt-1 text-xs text-muted">{r.error}</div>}
                    </td>
                    <td className={`${TD} font-mono text-xs`}>{r.model}</td>
                    <td className={TD}>{r.steps} of {r.max_steps}</td>
                    <td className={TD}>{r.tool_calls}</td>
                    <td className={`${TD} text-muted`}>{compact(r.tokens)}</td>
                    <td className={`${TD} font-mono text-xs`}>{r.key_id}</td>
                    <td className={`${TD} whitespace-nowrap text-muted`}>{localTime(r.created_at)}</td>
                  </tr>
                ))}
              </Table>
            )}
          </Panel>
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------- G-8

export function MissionsPage() {
  const app = useApp();
  const ask = useConfirm();
  const { dir, value: m, load, auto, setAuto } = useRead(ipc.gatewayMissions);
  const [dossier, setDossier] = useState<ipc.Dossier | null>(null);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  if (m && !m.enabled) {
    return <Panel title="Missions are off" note="Experimental missions (Autopilot and auto-improve) are not enabled on this gateway. Turn them on with the experimental options in Setup." />;
  }

  /** Pauses, resumes or stops one mission after the operator confirms it (admin port step 4). */
  const act = async (x: ipc.MissionRow, action: ipc.MissionAction) => {
    const what = { pause: "Pause", resume: "Resume", stop: "Stop" }[action];
    // SECURITY: every change is confirmed first, Cancel is the default (NIST AC-3); Rust checks the id and action.
    if (!(await ask({
      title: `${what} mission ${x.id}?`,
      body: {
        pause: "It stops after the step it is on and keeps its progress; Resume carries on from there.",
        resume: "It carries on from where it was paused, within its limits.",
        stop: "It ends for good and cannot be resumed. Its proposals and records stay.",
      }[action],
      yes: what, danger: action === "stop",
    }))) return;
    const r = await ipc.missionAction(dir, x.id, action);
    if (!r.ok) return app.fail(r.error);
    app.say(`Mission ${x.id}: ${{ pause: "paused", resume: "resumed", stop: "stopped" }[action]}.`);
    await load();
  };
  /** Reads a completion dossier (read-only) and shows it under the table. */
  const showDossier = async (id: string) => {
    const r = await ipc.missionDossier(dir, id);
    if (r.ok) setDossier(r.value); else app.fail(r.error);
  };

  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {m && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label="Missions" value={String(m.missions.length)} sub={m.states.map((s) => `${s.n} ${s.name}`).join(", ") || "none yet"} />
            <Stat label="Cycles run" value={compact(m.cycles)} />
            <Stat label="Tokens" value={compact(m.tokens)} sub={`${compact(m.tokens_today)} today of ${m.tokens_per_day_cap ? compact(m.tokens_per_day_cap) : "no"} daily cap`} />
            <Stat label="Switch" value={m.disabled ? "Off" : "On"} sub={m.disabled ? "the admin stopped every mission" : "missions may run"} />
          </div>
          <Panel title="Missions" note="Newest first. Goals are what someone typed; shown as plain text. As the gateway admin you can pause, resume or stop any mission; starting one, project switches, proposals and step approvals belong to the project's owner (website or TandemForge).">
            {m.missions.length === 0 ? <p className="m-0 text-[13px] text-muted">No mission yet.</p> : (
              <Table min={900} head={["Mission", "State", "Goal", "Cycle", "Checks", "Tasks", "Tokens", "Updated", "Action"]}>
                {m.missions.map((x) => (
                  <tr key={x.id} className="border-t border-line align-top">
                    <td className={`${TD} font-mono text-xs`} title={`project ${x.project_id}, key ${x.key_id}, model ${x.model}`}>{x.id}<div className="font-sans text-muted">{x.kind}</div></td>
                    <td className={TD}>
                      <Badge round tone={jobTone(x.state)}>{x.state}</Badge>
                      {x.waiting_approval && <div className="mt-1"><Badge round tone="warn">waiting for approval</Badge></div>}
                      {x.reason && <div className="mt-1 text-xs text-muted">{x.reason}</div>}
                    </td>
                    <td className={`${TD} max-w-[320px] break-words`}>{x.goal}</td>
                    <td className={`${TD} text-muted`}>{x.cycle}{x.max_cycles ? ` of ${x.max_cycles}` : ""}</td>
                    <td className={TD}>{x.checks_total ? `${x.checks_passed} of ${x.checks_total}` : "-"}</td>
                    <td className={TD}>{x.tasks_total ? `${x.tasks_done} of ${x.tasks_total}` : "-"}</td>
                    <td className={`${TD} text-muted`}>{compact(x.tokens)}</td>
                    <td className={`${TD} whitespace-nowrap text-muted`}>{localTime(x.updated_at)}</td>
                    <td className={`${TD} whitespace-nowrap text-right`}>
                      {/* Only the actions the gateway allows in this state; it checks again (409 otherwise). */}
                      {x.state === "running" && <Button className="mr-1.5" aria-label={`Pause ${x.id}`} onClick={() => void act(x, "pause")}>Pause</Button>}
                      {x.state === "paused" && !m.disabled && <Button className="mr-1.5" variant="primary" aria-label={`Resume ${x.id}`} onClick={() => void act(x, "resume")}>Resume</Button>}
                      {(x.state === "running" || x.state === "paused") && <Button className="mr-1.5" variant="danger" aria-label={`Stop ${x.id}`} onClick={() => void act(x, "stop")}>Stop</Button>}
                      {x.has_dossier && <Button aria-label={`Dossier of ${x.id}`} onClick={() => void showDossier(x.id)}>Dossier</Button>}
                    </td>
                  </tr>
                ))}
              </Table>
            )}
          </Panel>
          {dossier && <DossierPanel d={dossier} close={() => setDossier(null)} />}
        </>
      )}
    </>
  );
}

/** An Autopilot mission's completion dossier. Everything in it is shown as text (CWE-79); Rust cut and cleaned it. */
function DossierPanel({ d, close }: { d: ipc.Dossier; close: () => void }) {
  return (
    <Panel title={`Completion dossier of ${d.mission_id}`} actions={<Button onClick={close}>Close</Button>}
      note={`Finished ${localTime(d.completed_at)} after ${d.cycles} cycle(s), ${compact(d.tokens)} tokens and ${d.tool_calls} tool call(s). Checked on ${d.verified_on || "one environment"}${d.not_verified_on.length ? `; not checked on ${d.not_verified_on.join(", ")}` : ""}.`}>
      <p className="m-0 break-words text-[13px]">{d.goal}</p>
      {d.note && <p className="m-0 text-[13px] text-muted">{d.note}</p>}
      <p className="m-0 font-mono text-xs text-muted" title="Source version the checks ran on, and the head of the mission's event chain">
        project version {d.project_version}, source {d.source_manifest_sha256.slice(0, 16) || "-"}, events {d.events_head_sha256.slice(0, 16) || "-"}
      </p>
      <ul className="m-0 flex list-none flex-col gap-2 p-0" aria-label="Dossier checks">
        {d.checks.map((c, i) => (
          <li key={`${c.id}-${i}`} className="flex flex-col gap-1 border-t border-line pt-2 text-[13px]">
            <div className="flex flex-wrap items-center gap-2">
              <Badge round tone={c.passed ? "ok" : "err"}>{c.passed ? "passed" : "failed"}</Badge>
              <span className="font-mono text-xs">{c.id}</span>
              <span className="text-muted">exit {c.exit_code}{c.timed_out ? ", timed out" : ""}{c.error ? `, ${c.error}` : ""}</span>
            </div>
            {(c.stdout || c.stderr) && (
              <pre className="m-0 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-well p-2 font-mono text-xs">{[c.stdout, c.stderr].filter(Boolean).join("\n")}</pre>
            )}
          </li>
        ))}
      </ul>
      {d.tasks.length > 0 && (
        <p className="m-0 text-[13px] text-muted">Tasks: {d.tasks.filter((t) => t.state === "done").length} of {d.tasks.length} done.</p>
      )}
    </Panel>
  );
}

// ---------------------------------------------------------------- G-13

export function FederationPage() {
  const app = useApp();
  const ask = useConfirm();
  const { dir, value: f, load, auto, setAuto } = useRead(ipc.gatewayFederation);
  const [lists, setLists] = useState<ipc.HubLists | null>(null);
  const [level, setLevel] = useState<"public" | "trusted">("public");
  const [cName, setCName] = useState("");
  const [cLabel, setCLabel] = useState("");
  const [tLabel, setTLabel] = useState("");
  const [tPath, setTPath] = useState("");
  const isHub = !!f?.hub;

  // The hub's tokens and clusters, read whenever the federation view says this gateway is a hub.
  const loadLists = useCallback(async () => {
    if (!dir || !isHub) { setLists(null); return; }
    const r = await ipc.federationLists(dir);
    if (r.ok) setLists(r.value); else app.fail(r.error);
  }, [dir, isHub, f]);
  useEffect(() => { void loadLists(); }, [loadLists]);

  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const none = f && !f.member && !f.hub && !f.discovery;
  const labelOf = (id: string) => f?.hub?.members.find((m) => m.member_id === id)?.label || `${id.slice(0, 12)}…`;

  /** Runs one change after the operator confirms it, then reads everything again. */
  /** Returns true when the change was made. */
  const change = async (q: { title: string; body: string; yes: string; danger?: boolean }, action: ipc.FedAction, id = "", value = "", done = ""): Promise<boolean> => {
    // SECURITY: every federation change is confirmed first, Cancel is the default (NIST AC-3).
    if (!(await ask(q))) return false;
    const r = await ipc.federationChange(dir, action, id, value);
    if (!r.ok) { app.fail(r.error); return false; }
    if (done) app.say(done);
    await load();
    return true;
  };

  const makeToken = async () => {
    const label = tLabel.trim();
    if (!tPath.trim()) return app.fail("Type the full path for the new token file first.");
    if (!(await ask({
      title: `Make a join token${label ? ` for ${label}` : ""}?`,
      body: "Whoever holds it can ask to join this hub as a member gateway; you still approve it here. It is written once to the file you named, readable only by you.",
      yes: "Make token",
    }))) return;
    const r = await ipc.createFederationToken(dir, label, tPath.trim());
    if (!r.ok) return app.fail(r.error);
    app.say(`Join token ${r.value.token_id} written to ${tPath.trim()}.\nSend the file privately to the member gateway's operator; it goes where GATEWAY_FEDERATION_TOKEN_FILE points. Delete your copy once it is sent.`);
    setTLabel(""); setTPath("");
    // Read both: the token table and the hub view, whose "Join tokens" count changes too.
    await Promise.all([loadLists(), load()]);
  };

  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {none && <Panel title="Not linked" note="This gateway is not a member of a hub, is not a hub, and does not advertise itself. It serves only its own nodes and keys." />}
      {f?.member && (
        <Panel title="Member of a hub" note="This gateway lends spare capacity to a hub and takes requests from it, within the limits below."
          actions={f.member.state !== "left" && (
            <Button variant="danger" onClick={() => void change({
              title: "Leave this hub?",
              body: "The link ends at once and requests from the hub that are running now are cancelled. The gateway remembers it across restarts; joining again needs a new token from the hub.",
              yes: "Leave hub", danger: true,
            }, "leave", "", "", "Left the hub.")}>Leave hub</Button>
          )}>
          <div className="flex flex-wrap gap-3">
            <Stat label="Link" value={f.member.state || "-"} sub={f.member.last_heartbeat_at ? `last heartbeat ${f.member.last_heartbeat_at}` : "no heartbeat yet"} />
            <Stat label="In flight" value={String(f.member.in_flight)} sub={`at most ${f.member.max_concurrent}`} />
            <Stat label="Tokens served" value={compact(f.member.prompt_tokens + f.member.completion_tokens)} sub={`${compact(f.member.requests)} requests, cap ${compact(f.member.monthly_tokens)} a month`} />
          </div>
          <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-[13px]">
            <dt className="text-muted">Hub</dt><dd className="m-0 break-all font-mono text-xs">{f.member.hub_url} ({f.member.hub_id})</dd>
            <dt className="text-muted">This member</dt><dd className="m-0 break-all font-mono text-xs">{f.member.member_id}</dd>
          </dl>
          {f.member.last_error && <p className="m-0 text-[13px] text-err">Last error: {f.member.last_error}</p>}
        </Panel>
      )}
      {f?.hub && (
        <Panel title="Hub for other gateways" note={`Hub ${f.hub.hub_id}, members join on ${f.hub.listen}. Capacity and labels are what members report. Approving lets a member gateway take your users' requests at the level you pick; revoking cuts it off at once.`}>
          <div className="flex flex-wrap items-end gap-3">
            <Stat label="Members" value={String(f.hub.approved)} sub={`${f.hub.pending} waiting, ${f.hub.revoked} revoked`} />
            <Stat label="Connected now" value={String(f.hub.connected)} />
            <Stat label="Join tokens" value={String(f.hub.tokens)} />
            <Field label="Level for approvals" hint="trusted: gateways you know; public: anyone. A member gateway is never private." className="ml-auto w-[200px]">
              <Select value={level} onChange={(e) => setLevel(e.target.value as "public" | "trusted")}>
                <option value="public">public</option><option value="trusted">trusted</option>
              </Select>
            </Field>
          </div>
          {f.hub.members.length > 0 && (
            <Table min={900} head={["Member", "Status", "Trust", "Link", "Cluster", "Nodes", "In flight", "Action"]}>
              {f.hub.members.map((x) => {
                const who = x.label || x.member_id.slice(0, 12);
                return (
                  <tr key={x.member_id} className="border-t border-line">
                    <td className={TD}><span className="font-medium">{x.label || "(no label)"}</span><div className="font-mono text-xs text-muted">{x.member_id}</div></td>
                    <td className={TD}><Badge round tone={x.status === "approved" ? "ok" : x.status === "pending" ? "warn" : "muted"}>{x.status}</Badge></td>
                    <td className={`${TD} text-muted`}>{x.trust}</td>
                    <td className={TD}><Badge round tone={x.connected ? "ok" : "muted"}>{x.connected ? "connected" : "offline"}</Badge>{x.last_seen && <div className="text-xs text-muted">{x.last_seen}</div>}</td>
                    <td className={TD}>
                      {x.status === "revoked" || !lists ? <span className="text-muted">{x.cluster || "-"}</span> : (
                        <Select aria-label={`Cluster of ${who}`} className="h-8 min-w-[120px]" value={x.cluster}
                          onChange={(e) => void change({
                            title: `Move ${who} ${e.target.value ? `to ${e.target.value}` : "out of its cluster"}?`,
                            body: "Requests that pick a cluster reach this member through its new cluster from now on.",
                            yes: "Move",
                          }, "move", x.member_id, e.target.value, `${who} moved.`)}>
                          <option value="">none</option>
                          {lists.clusters.map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
                        </Select>
                      )}
                    </td>
                    <td className={TD}>{x.entries}</td>
                    <td className={TD}>{x.in_flight}</td>
                    <td className={`${TD} whitespace-nowrap text-right`}>
                      {/* A waiting member always gets Approve, even when its reported trust already equals the chosen
                          level (the hub shows "public" before approval); an approved one only when the level differs. */}
                      {(x.status === "pending" || (x.status !== "revoked" && x.trust !== level)) && (
                        <Button className="mr-1.5" variant={x.status === "pending" ? "primary" : "default"} aria-label={`${x.status === "pending" ? "Approve" : "Set level"} ${who}`}
                          onClick={() => void change({
                            title: `${x.status === "pending" ? "Approve" : "Change the level of"} ${who}?`,
                            body: `It will take your users' requests that allow ${level} gateways, within the limits it reports.`,
                            yes: x.status === "pending" ? "Approve" : "Set level",
                          }, "approve", x.member_id, level, `${who} is ${level}.`)}>
                          {x.status === "pending" ? "Approve" : `Make ${level}`}
                        </Button>
                      )}
                      {x.status !== "revoked" && (
                        <Button variant="danger" aria-label={`Revoke ${who}`} onClick={() => void change({
                          title: `Revoke ${who}?`,
                          body: "Its link ends and it leaves routing at once; its token stops working. To come back it needs a new token.",
                          yes: "Revoke", danger: true,
                        }, "revoke", x.member_id, "", `${who} revoked.`)}>Revoke</Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </Table>
          )}
        </Panel>
      )}
      {f?.hub && lists && (
        <Panel title="Clusters" note="Groups of member gateways that requests can ask for by name. Only an empty cluster can be deleted.">
          <form className="flex flex-wrap items-end gap-2" onSubmit={(ev) => {
            ev.preventDefault();
            const name = cName.trim();
            void change({ title: `Make cluster ${name}?`, body: "An empty cluster; move member gateways into it from the table above.", yes: "Make cluster" },
              "create_cluster", name, cLabel.trim(), `Cluster ${name} made.`).then((made) => { if (made) { setCName(""); setCLabel(""); } });
          }}>
            <Field label="Name" hint="1 to 32 lowercase letters, digits or -, for example eu-west." className="w-[200px]">
              <TextInput className="font-mono" value={cName} maxLength={32} placeholder="eu-west" onChange={(e) => setCName(e.target.value)} />
            </Field>
            <Field label="Label (optional)" hint="At most 64 letters, digits, spaces or . _ : @ -" className="min-w-[200px] flex-1">
              <TextInput value={cLabel} maxLength={64} placeholder="Europe, west" onChange={(e) => setCLabel(e.target.value)} />
            </Field>
            <Button type="submit" disabled={!cName.trim()}>Make cluster</Button>
          </form>
          {lists.clusters.length > 0 && (
            <Table min={560} head={["Cluster", "Members", "", "Action"]}>
              {lists.clusters.map((c) => (
                <tr key={c.name} className="border-t border-line">
                  <td className={TD}><span className="font-mono text-xs">{c.name}</span>{c.label && <div className="text-xs text-muted">{c.label}</div>}</td>
                  <td className={TD}>{c.members.length ? c.members.map(labelOf).join(", ") : <span className="text-muted">empty</span>}</td>
                  <td className={TD}>{c.open && <Badge round tone="info">new members join here</Badge>}</td>
                  <td className={`${TD} text-right`}>
                    <Button variant="danger" aria-label={`Delete cluster ${c.name}`} disabled={c.members.length > 0}
                      onClick={() => void change({ title: `Delete cluster ${c.name}?`, body: "It is empty; nothing else changes.", yes: "Delete", danger: true },
                        "delete_cluster", c.name, "", `Cluster ${c.name} deleted.`)}>Delete</Button>
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}
      {f?.hub && lists && (
        <Panel title="Join tokens" note="A member gateway's operator needs one token to ask to join; you still approve the member above. A token is written once to a file you name and is never shown here.">
          <div className="flex flex-wrap items-end gap-2">
            <Field label="Label" hint="Who the token is for, at most 64 letters, digits, spaces or . _ : @ -" className="w-[220px]">
              <TextInput value={tLabel} maxLength={64} placeholder="lab gateway" onChange={(e) => setTLabel(e.target.value)} />
            </Field>
            <Field label="Save as" hint="Full path of a new file, for example C:\Users\you\Documents\lab.p2pfedtoken. It must not exist yet." className="min-w-[260px] flex-1">
              <PathInput kind="fedtoken" title="Save the new token as" save={suggestFileName(tLabel, "p2pfedtoken", "gateway")} onProblem={app.fail} value={tPath} onChange={setTPath} placeholder="full path of the new token file" />
            </Field>
            <Button variant="primary" onClick={() => void makeToken()}>Write token file</Button>
          </div>
          {lists.tokens.length > 0 && (
            <Table min={640} head={["Token", "Label", "Used by", "State", "Action"]}>
              {lists.tokens.map((t) => (
                <tr key={t.token_id} className="border-t border-line">
                  <td className={`${TD} font-mono text-xs`}>{t.token_id}</td>
                  <td className={TD}>{t.label || <span className="text-muted">(no label)</span>}</td>
                  <td className={TD}>{t.member_id ? labelOf(t.member_id) : <span className="text-muted">unused</span>}</td>
                  <td className={TD}><Badge round tone={t.revoked ? "muted" : t.member_id ? "ok" : "info"}>{t.revoked ? "revoked" : t.member_id ? "used" : "open"}</Badge></td>
                  <td className={`${TD} text-right`}>
                    {!t.revoked && (
                      <Button variant="danger" aria-label={`Revoke token ${t.token_id}`} onClick={() => void change({
                        title: `Revoke token ${t.token_id}?`,
                        body: t.member_id ? "A member gateway joined with it, so that member is revoked too and its link ends at once." : "Nobody can join with it any more.",
                        yes: "Revoke", danger: true,
                      }, "revoke_token", t.token_id, "", `Token ${t.token_id} revoked.`)}>Revoke</Button>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}
      {f?.discovery && (
        <Panel title="Discovery" note="Signed adverts that let others find this gateway.">
          <p className="m-0 text-[13px]">Advertised as <span className="font-mono text-xs">{f.discovery.gateway_id}</span> in {f.discovery.directories} director{f.discovery.directories === 1 ? "y" : "ies"}; joining is <span className="font-medium">{f.discovery.enrollment || "-"}</span>.</p>
        </Panel>
      )}
    </>
  );
}

// ---------------------------------------------------------------- G-14

/** A number range or the allowed choices, in words. */
function rangeText(s: ipc.Setting): string {
  if (s.options.length) return s.options.join(", ");
  if (s.min !== null && s.max !== null) return `${s.min} to ${s.max}`;
  if (s.min !== null) return s.kind === "secret" ? `at least ${s.min} characters` : `at least ${s.min}`;
  if (s.max !== null) return `at most ${s.max}`;
  return "";
}

export function GatewaySettingsPage() {
  const app = useApp();
  const { dir, value: st, load } = useRead(ipc.gatewaySettings);
  const [q, setQ] = useState("");
  const [group, setGroup] = useState("");
  /** The "Change a setting" row: the name picked and its new value. */
  const [pick, setPick] = useState("");
  const [pickValue, setPickValue] = useState("");
  const [text, setText] = useState("");
  const [check, setCheck] = useState<ipc.Check | null>(null);
  const [savedMsg, setSavedMsg] = useState("");
  const [busy, setBusy] = useState(false);
  // The saved file is read from the setup folder, not the gateway, so it shows even while the gateway is stopped.
  const saved = useRead(ipc.gatewaySavedSettings);
  const groups = useMemo(() => [...new Set((st?.settings ?? []).map((s) => s.group))].sort(), [st]);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const needle = q.trim().toLowerCase();
  // SECURITY: a plain substring test, never a regex built from typed text (CWE-1333).
  const shown = (st?.settings ?? []).filter((s) => (!group || s.group === group) &&
    (!needle || s.key.toLowerCase().includes(needle) || s.help.toLowerCase().includes(needle)));

  /** Turns "NAME=value" lines into pairs; blank lines and # comments are skipped. Rust checks every name and value. */
  function pairs(): [string, string][] {
    return text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => {
      const i = l.indexOf("=");
      return (i < 0 ? [l, ""] : [l.slice(0, i).trim(), l.slice(i + 1).trim()]) as [string, string];
    });
  }

  async function run() {
    setCheck(null);
    setSavedMsg("");
    const r = await ipc.checkSettings(dir, pairs());
    if (!r.ok) { app.fail(r.error); return; }
    setCheck(r.value);
  }

  /**
   * Saves `changes` (an empty value removes a setting). Rust merges them with the saved file, the gateway checks the
   * merged set, and the file is written only when it passes.
   */
  async function save(changes: [string, string][]) {
    setBusy(true);
    setCheck(null);
    setSavedMsg("");
    const r = await ipc.saveGatewaySettings(dir, changes);
    setBusy(false);
    if (!r.ok) { app.fail(r.error); return; }
    setCheck(r.value.check);
    if (r.value.saved) {
      setSavedMsg("Saved to this setup. Press Start on Home to apply it.");
      void saved.load();
    }
  }

  const picked = st?.settings.find((s) => s.key === pick.trim() && s.kind !== "secret");

  return (
    <>
      <Panel title="Check a change" note="Pick what to change, or type settings as NAME=value, one per line; the gateway runs its own start-up rules on them. Check saves nothing. Save to this setup keeps them in this setup's gateway-settings.env when they pass; an empty value (NAME=) removes a saved one. Secrets are set in Setup and cannot be typed here.">
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Change" hint="Pick a setting by name or by what it does. Secrets are set in Setup." className="min-w-[240px] flex-[2]">
            <ComboInput value={pick} placeholder="pick a setting" choices={settingChoices(st?.settings ?? [])} onChange={(k) => { setPick(k); setPickValue(""); }} />
          </Field>
          <Field label="To" hint="Its choices, or numbers around its default. Other values can be typed." className="min-w-[160px] flex-1">
            <ComboInput value={pickValue} placeholder={picked?.default || "new value"} choices={picked ? settingValues(picked) : []} onChange={setPickValue} />
          </Field>
          <Button disabled={!picked || !pickValue.trim()} onClick={() => { if (picked) { setText((t) => putSettings(t, [[picked.key, pickValue.trim()]])); setCheck(null); setPick(""); setPickValue(""); } }}>Add</Button>
        </div>
        {picked && <p className="m-0 text-xs text-muted" aria-live="polite">{picked.help}{rangeText(picked) ? ` Allowed: ${rangeText(picked)}.` : ""}</p>}
        <textarea
          aria-label="Settings to check" rows={4} maxLength={20000} spellCheck={false} value={text}
          placeholder={"IP_RATE_RPS=30\nMAX_CONCURRENT_PER_KEY=4"}
          onChange={(x) => { setText(x.target.value); setCheck(null); }}
          className="w-full rounded-lg border border-line bg-well p-3 font-mono text-xs text-fg outline-none focus-visible:ring-2 focus-visible:ring-accent"
        />
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" disabled={!text.trim() || busy} onClick={() => void run()}>Check</Button>
          <Button disabled={!text.trim() || busy} onClick={() => void save(pairs())}>Save to this setup</Button>
          {check && (check.valid
            ? <Badge round tone="ok">These settings pass the gateway's rules</Badge>
            : <Badge round tone="err">{check.error || "These settings do not pass"}</Badge>)}
          {check?.note && <span className="text-xs text-muted">{check.note}</span>}
          {savedMsg && <span className="text-xs font-medium text-ok">{savedMsg}</span>}
        </div>
      </Panel>
      <Panel
        title="Saved in this setup"
        note="These settings are in this setup's gateway-settings.env and apply each time the gateway starts. Settings that compose.yml sets itself always win, so they cannot be saved here."
        actions={<Button onClick={() => void saved.load()}>Refresh</Button>}
      >
        {saved.value && (saved.value.values.length === 0
          ? <p className="m-0 text-[13px] text-muted">Nothing saved yet; the gateway uses its defaults and what Setup chose.</p>
          : (
            <Table min={560} head={["Setting", "Saved value", ""]}>
              {saved.value.values.map(([k, v]) => (
                <tr key={k} className="border-t border-line">
                  <td className={`${TD} font-mono text-xs`}>{k}</td>
                  <td className={`${TD} max-w-[320px] break-all font-mono text-xs`}>{v}</td>
                  <td className={`${TD} text-right`}>
                    <Button disabled={busy} aria-label={`Remove ${k}`} onClick={() => void save([[k, ""]])}>Remove</Button>
                  </td>
                </tr>
              ))}
            </Table>
          ))}
        {saved.value && saved.value.managed.length > 0 && (
          <details className="text-[13px]">
            <summary className="cursor-pointer text-muted">{saved.value.managed.length} settings compose.yml sets itself</summary>
            <p className="mb-0 mt-2 break-words font-mono text-xs text-muted">{saved.value.managed.join(", ")}</p>
          </details>
        )}
      </Panel>
      <Panel
        title="Every setting"
        note={st ? `${st.settings.length} settings. Each is GATEWAY_ plus the name, set in the gateway's environment. This list shows defaults and help, never this gateway's current values.` : "Reading the gateway."}
        actions={<Button onClick={() => void load()}>Refresh</Button>}
      >
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Search" hint="Shows settings whose name or help contains this text (not case-sensitive)." className="min-w-[220px] flex-1">
            <TextInput value={q} maxLength={100} placeholder="for example rate or tls" onChange={(x) => setQ(x.target.value)} />
          </Field>
          <Field label="Group" className="w-[180px]">
            <Select value={group} onChange={(x) => setGroup(x.target.value)}>
              <option value="">all groups</option>
              {groups.map((g) => <option key={g} value={g}>{g}</option>)}
            </Select>
          </Field>
        </div>
        <span className="text-xs text-muted">{shown.length} shown</span>
        {shown.length > 0 && (
          <Table min={760} head={["Setting", "Type", "Default", "Range", "What it does"]}>
            {shown.map((s) => (
              <tr key={s.key} className="border-t border-line align-top">
                <td className={`${TD} font-mono text-xs`}>{s.key}<div className="font-sans text-muted">{s.group}</div></td>
                <td className={TD}>{s.kind === "secret" ? <Badge round tone="warn">secret</Badge> : <span className="text-muted">{s.kind}</span>}</td>
                <td className={`${TD} max-w-[180px] break-all font-mono text-xs`}>{s.default || "-"}</td>
                <td className={`${TD} text-muted`}>{rangeText(s) || "-"}</td>
                <td className={`${TD} max-w-[420px]`}>{s.help}</td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      {st && st.presets.length > 0 && (
        <Panel title="Presets" note="Starting points for common setups. Secrets are never part of a preset.">
          <div className="flex flex-wrap gap-3">
            {st.presets.map((p) => (
              <details key={p.id} className="min-w-[240px] flex-1 rounded-xl border border-line bg-panel p-4">
                <summary className="cursor-pointer font-semibold">{p.name}</summary>
                <p className="mb-2 mt-1 text-[13px] text-muted">{p.help}</p>
                <pre className="m-0 overflow-x-auto rounded-lg bg-well p-2 font-mono text-xs">{p.values.map(([k, v]) => `${k}=${v}`).join("\n")}</pre>
                <Button className="mt-2" aria-label={`Use the ${p.name} preset`} onClick={() => { setText((t) => putSettings(t, p.values)); setCheck(null); app.say(`The ${p.name} values are in Check a change above. Nothing is saved until you press Save to this setup.`); }}>Use these values</Button>
              </details>
            ))}
          </div>
        </Panel>
      )}
    </>
  );
}

// ---------------------------------------------------------------- G-16

export function ExperimentalPage() {
  const app = useApp();
  const ask = useConfirm();
  const { dir, value: x, load, auto, setAuto } = useRead(ipc.gatewayExperimental);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const st = x?.self_training;

  /** Flips one gateway-wide switch after the operator confirms it (admin port step 4). */
  const flip = async (what: ipc.ExperimentalSwitch, on: boolean) => {
    const q = what === "missions"
      ? on
        ? { title: "Switch missions back on?", body: "Owners can start Autopilot and Auto Improve missions again. Nothing that was stopped restarts by itself.", yes: "Switch on" }
        : { title: "Switch every mission off?", body: "Every running or paused Autopilot and Auto Improve mission stops at once, and no new one can start until you switch them back on.", yes: "Switch off", danger: true }
      : on
        ? { title: "Resume idle evaluations?", body: "Idle nodes that opted in get short evaluation questions again.", yes: "Resume" }
        : { title: "Pause idle evaluations?", body: "No new evaluation is sent to idle nodes until you resume. Scores so far stay. The gateway keeps this choice across restarts.", yes: "Pause" };
    // SECURITY: confirmed first, Cancel is the default (NIST AC-3); both routes are admin-only on the gateway (AC-6).
    if (!(await ask(q))) return;
    const r = await ipc.experimentalSwitch(dir, what, on);
    if (!r.ok) return app.fail(r.error);
    app.say(what === "missions"
      ? on ? "Missions are switched on." : `Missions are switched off; ${r.value} stopped.`
      : on ? "Idle evaluations resumed." : "Idle evaluations paused.");
    await load();
  };

  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {x && (
        <>
          <Panel title="Features" note="Experimental features are off unless the operator turns them on in Setup. As the gateway admin you can switch every mission off or on and pause idle evaluations here; each asks first.">
            <ul className="m-0 flex list-none flex-col gap-2 p-0 text-[13px]">
              <li className="flex flex-wrap items-center gap-2"><Badge round tone={x.missions_available ? "ok" : "muted"}>{x.missions_available ? "on" : "off"}</Badge><span className="font-medium">Auto-improve missions</span><span className="text-muted">models propose and test small changes to a project</span></li>
              <li className="flex flex-wrap items-center gap-2"><Badge round tone={x.autopilot_available ? "ok" : "muted"}>{x.autopilot_available ? "on" : "off"}</Badge><span className="font-medium">Autopilot</span><span className="text-muted">long missions with acceptance checks and a task board</span></li>
              <li className="flex flex-wrap items-center gap-2"><Badge round tone={st ? (st.paused ? "warn" : "ok") : "muted"}>{st ? (st.paused ? "paused" : "on") : "off"}</Badge><span className="font-medium">Idle evaluations</span><span className="text-muted">idle nodes answer short questions with known answers; no model is trained</span></li>
            </ul>
            {x.missions_available && (
              <p className="m-0 text-[13px] text-muted">
                {x.disabled ? "The admin switch has stopped every mission. " : ""}
                Limits: {x.max_active} active at once, {x.max_cycles} cycles and {x.max_hours} hours per mission, {compact(x.tokens_per_day)} tokens a day.
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              {x.missions_available && (x.disabled
                ? <Button variant="primary" onClick={() => void flip("missions", true)}>Switch missions on</Button>
                : <Button variant="danger" onClick={() => void flip("missions", false)}>Switch every mission off</Button>)}
              {st && (st.paused
                ? <Button variant="primary" onClick={() => void flip("self_training", true)}>Resume idle evaluations</Button>
                : <Button onClick={() => void flip("self_training", false)}>Pause idle evaluations</Button>)}
            </div>
          </Panel>
          {st && (
            <Panel title="Idle evaluation scores" note={`Every ${st.eval_hours} hour(s) while nodes are idle. ${st.in_flight} running now; ${st.sent} sent, ${st.completed} completed, ${st.refused} refused, ${st.timeouts} timed out.`}>
              {st.scores.length === 0 ? <p className="m-0 text-[13px] text-muted">No score yet.</p> : (
                <Table min={640} head={["Model", "Environment", "Trust", "Passed", "Last run"]}>
                  {st.scores.map((s, i) => (
                    <tr key={`${s.model}-${s.environment}-${i}`} className="border-t border-line">
                      <td className={`${TD} font-mono text-xs`}>{s.model}</td>
                      <td className={`${TD} text-muted`}>{s.environment || "-"}</td>
                      <td className={`${TD} text-muted`}>{s.trust}</td>
                      <td className={TD}>
                        <progress className="h-1.5 w-20 align-middle accent-accent" max={1} value={s.pass_rate} aria-label={`${s.model} pass rate`} />
                        <span className="ml-2 text-xs">{s.passed} of {s.tasks} ({Math.round(s.pass_rate * 100)}%)</span>
                      </td>
                      <td className={`${TD} whitespace-nowrap text-muted`}>{localTime(s.last_at)}</td>
                    </tr>
                  ))}
                </Table>
              )}
            </Panel>
          )}
        </>
      )}
    </>
  );
}
