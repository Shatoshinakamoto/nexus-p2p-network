// File: decentralized/web/src/pages/Experimental.tsx
// Purpose: the Experimental tab (ADR-022): Auto Improve toggle and resource scope per project (owner only), start/pause/resume/
//   stop of a mission, a polled status log, stats and proposals to accept, snooze or dismiss. Everything is off until the project
//   owner switches it on; the gateway enforces roles, caps and the administrator's kill switch, this page only shows state and
//   sends the person's choices.
// Security controls: all model-written text (goal, events, proposals, sources) is rendered as text by React (CWE-79); links in
//   sources are shown as plain text and never made clickable or fetched (CWE-918); no inline styles (strict CSP).
import { useCallback, useEffect, useState } from "react";
import { Api, ApiError, type ExpFlags, type ExpOverview, type Mission, type MissionEvent, type MissionStats, type Project, type Proposal } from "../api";
import { ChoiceInput, IMPROVE_GOALS } from "../choices";

const msg = (e: unknown): string => (e instanceof ApiError ? e.message : "Could not reach the gateway.");

export function Experimental({ api }: { api: Api }) {
  const [ov, setOv] = useState<ExpOverview | null>(null); const [projects, setProjects] = useState<Project[]>([]); const [models, setModels] = useState<string[]>([]);
  const [stats, setStats] = useState<MissionStats | null>(null); const [missions, setMissions] = useState<Mission[]>([]);
  const [pid, setPid] = useState(""); const [flags, setFlags] = useState<ExpFlags | null>(null); const [props, setProps] = useState<Proposal[]>([]);
  const [open, setOpen] = useState(""); const [events, setEvents] = useState<MissionEvent[]>([]);
  const [goal, setGoal] = useState(""); const [model, setModel] = useState(""); const [err, setErr] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [o, p] = await Promise.all([api.expOverview(), api.projects()]);
      // The mission routes answer 503 while the feature is off on this gateway, so they are only called when it is on.
      const on = o.auto_improve.available || o.autopilot.available;
      const [s, m] = on ? await Promise.all([api.missionStats().catch(() => null), api.missions().catch(() => [] as Mission[])]) : [null, [] as Mission[]];
      setOv(o); setProjects(p); setStats(s); setMissions(m);
    } catch (e) { setErr(msg(e)); }
  }, [api]);
  useEffect(() => { void refresh(); api.models().then(setModels).catch(() => undefined); }, [refresh, api]);
  const loadProject = useCallback(async () => {
    if (!pid) { setFlags(null); setProps([]); return; }
    try { setFlags(await api.expFlags(pid)); setProps(await api.proposals(pid)); } catch (e) { setErr(msg(e)); }
  }, [api, pid]);
  useEffect(() => { void loadProject(); }, [loadProject]);
  // The lists and the open status log refresh every 5 seconds while the tab is shown.
  useEffect(() => { const t = setInterval(() => { void refresh(); void loadProject(); }, 5000); return () => clearInterval(t); }, [refresh, loadProject]);
  useEffect(() => {
    if (!open) { setEvents([]); return; }
    let live = true; const pull = () => api.missionEvents(open).then((e) => live && setEvents(e)).catch(() => undefined);
    void pull(); const t = setInterval(pull, 5000); return () => { live = false; clearInterval(t); };
  }, [api, open]);

  const act = (p: Promise<unknown>) => p.then(() => { setErr(""); return Promise.all([refresh(), loadProject()]); }).catch((e) => setErr(msg(e)));
  const proj = projects.find((p) => p.id === pid); const available = ov?.auto_improve.available;
  const mine = missions.filter((m) => m.project_id === pid); const running = mine.some((m) => m.state === "running" || m.state === "paused");
  const owner = proj?.role === "owner";

  return (
    <section>
      <h2>Experimental <span className="badge">experimental</span></h2>
      <p className="muted">Auto Improve asks a model, in the background and within fixed limits, for ideas, routes and integrations for a project. It only writes proposals for you to accept or dismiss; it never changes files or runs code. It is off until the project owner switches it on, and the gateway administrator can stop it at any time.</p>
      {ov?.disabled && <p role="status" className="error">An administrator has switched experimental features off on this gateway.</p>}
      {ov && !available && <p role="status" className="muted">Auto Improve is not enabled on this gateway.</p>}
      <p className="muted">Autopilot (acceptance checks run in a sandbox, with approved edits) needs a gateway that holds project files on nodes, such as the Go gateway; it is not offered on this network gateway.</p>
      {err && <p role="alert" className="error">{err}</p>}
      {stats && <div className="stats" data-testid="exp-stats">
        <div className="card"><strong>{Object.entries(stats.missions).map(([k, v]) => `${v} ${k}`).join(", ") || "none"}</strong><span className="muted">missions</span></div>
        <div className="card"><strong>{stats.cycles}</strong><span className="muted">cycles</span></div>
        <div className="card"><strong>{stats.tokens_today}/{stats.tokens_per_day_cap}</strong><span className="muted">tokens today</span></div>
      </div>}
      <div className="card">
        <label>Project<select value={pid} onChange={(e) => { setPid(e.target.value); setOpen(""); }}><option value="">Choose a project</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.role})</option>)}</select></label>
        {pid && flags && <>
          <label className="check"><input type="checkbox" checked={flags.auto_improve} disabled={!available || !owner} onChange={(e) => void act(api.setExpFlags(pid, { auto_improve: e.target.checked, resource_scope: flags.resource_scope }))} /> Auto Improve {!owner && <span className="muted">(only the project owner can change this)</span>}</label>
          <label>Models may run on<select value={flags.resource_scope} disabled={!owner} onChange={(e) => void act(api.setExpFlags(pid, { auto_improve: flags.auto_improve, resource_scope: e.target.value as "own" | "public" }))}>
            <option value="own">this gateway&apos;s own and trusted nodes</option><option value="public">also public network nodes (sends the project name and file names)</option></select></label>
          {flags.auto_improve && !running && <form onSubmit={(e) => { e.preventDefault(); void act(api.startMission(pid, goal, model)); }}>
            <label>Goal<ChoiceInput choices={IMPROVE_GOALS} value={goal} minLength={3} maxLength={1000} onChange={(e) => setGoal(e.target.value)} required /></label>
            <label>Model<select value={model} onChange={(e) => setModel(e.target.value)} required><option value="">Choose</option>{models.map((m) => <option key={m} value={m}>{m}</option>)}</select></label>
            <button className="primary" type="submit">Start Auto Improve</button></form>}
        </>}
      </div>
      {mine.map((m) => (
        <div className="card" key={m.id}>
          <strong>{m.kind} mission</strong> <span className="badge">{m.state}{m.reason ? `: ${m.reason}` : ""}</span>
          <p>{m.goal}</p>
          <p className="muted">cycle {m.cycle}/{m.max_cycles} · {m.tokens} tokens · {m.proposals_created} proposals · {m.model} · scope {m.resource_scope}</p>
          {m.state === "running" && <button onClick={() => void act(api.controlMission(m.id, "pause"))}>Pause</button>}
          {m.state === "paused" && <button onClick={() => void act(api.controlMission(m.id, "resume"))}>Resume</button>}
          {(m.state === "running" || m.state === "paused") && <button onClick={() => void act(api.controlMission(m.id, "stop"))}>Stop</button>}
          <button onClick={() => setOpen(open === m.id ? "" : m.id)}>{open === m.id ? "Hide status log" : "Status log"}</button>
          {open === m.id && <ol className="exp-log" data-testid="exp-events">{events.length === 0 ? <li>No events yet.</li> : events.map((ev) => <li key={ev.seq}>{new Date(ev.at * 1000).toLocaleTimeString()} {ev.type} {ev.text}</li>)}</ol>}
        </div>
      ))}
      {pid && <><h3>Proposals</h3>{props.length === 0 ? <p className="muted">None yet.</p> : <ul className="cards">{props.map((p) => (
        <li key={p.id} className="card" data-testid="exp-proposal">
          <strong>{p.title}</strong> <span className="badge">{p.kind}</span> <span className="badge">{p.effort}</span> <span className="badge">{p.state}</span>
          <p>{p.rationale}</p>
          {p.steps.length > 0 && <ol>{p.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>}
          {p.sources.length > 0 && <p className="muted">Sources (not fetched, check before trusting): {p.sources.join(" · ")}</p>}
          {proj?.role !== "viewer" && <>
            <button onClick={() => void act(api.decideProposal(pid, p.id, "accept"))}>Accept</button>
            <button onClick={() => void act(api.decideProposal(pid, p.id, "snooze"))}>Snooze 7 days</button>
            <button onClick={() => void act(api.decideProposal(pid, p.id, "dismiss"))}>Dismiss</button></>}
        </li>))}</ul>}</>}
    </section>
  );
}
