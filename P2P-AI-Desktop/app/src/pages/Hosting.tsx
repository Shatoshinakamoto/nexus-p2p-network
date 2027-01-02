/**
 * pages/Hosting.tsx -- "Storage and sites": lend this computer within limits, and publish sites on other people's computers
 * (plan rows DSV-70 and DSV-15, docs/features/peer-hosting.md).
 *
 * Purpose: three panels. "Limits for everything" edits the one file that limits every lending program on this computer, and
 * pauses them all. "Lend this computer" edits the limits of `p2phost serve` (folders, free space, upload, hours, people,
 * relays) and starts or stops it. "Publish a site" makes a signed release of a folder, shows it in the person's own browser
 * first, and then sends it to the chosen providers.
 * Trust boundary: Rust (hosting.rs, hosting_cmds.rs) checks every value and starts one fixed program; its answers are shown
 * as React text only (CWE-79).
 * Security: nothing is sent and nobody can store anything until the person says so: publishing and sending are two steps, a
 * folder that seems to hold keys or passwords is stopped and each file has to be looked at first (CWE-200, CWE-312), and the
 * list of people who may store here starts empty (CWE-862).
 * Dependencies: react, the app's ui components, ipc.ts, hosting.ts.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { bytesText } from "../view.ts";
import {
  findings, fromDraft, fromLendDraft, LEND_KINDS, lendingText, reports, reportText, siteName, toDraft, toLendDraft, type Finding, type LendDraft,
  type LimitsDraft, type Report,
} from "../hosting.ts";
import { Badge, Button, Checkbox, Field, TextArea, Panel, Select, TextInput, cx } from "../components/ui/index.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";

const AREA = "box-border w-full rounded-lg border border-line bg-panel px-2.5 py-2 font-mono text-xs text-fg";

/** A value with a Copy button: keys are too long to type. */
function Copy({ label, value }: { label: string; value: string }) {
  const app = useApp();
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); app.say(`${label} copied.`); } catch { app.fail("The clipboard could not be used."); }
  };
  return (
    <div className="flex flex-wrap items-center gap-2 text-[13px]">
      <span className="text-muted">{label}</span>
      <code className="min-w-0 break-all rounded bg-well px-1.5 py-0.5 text-xs">{value}</code>
      <Button onClick={() => void copy()} aria-label={`Copy ${label.toLowerCase()}`}>Copy</Button>
    </div>
  );
}

export function HostingPage() {
  const app = useApp();
  const dir = app.dir.trim();
  const [st, setSt] = useState<ipc.HostingStatus | null>(null);
  const load = useCallback(async () => {
    if (!dir) return;
    const r = await ipc.hostingStatus(dir);
    if (r.ok) setSt(r.value); else app.fail(r.error);
  }, [dir]);
  useEffect(() => { setSt(null); void load(); }, [load]);
  if (!dir) return <Panel title="No setup folder open" note="Open this computer's setup folder on the Setup page first." />;
  if (!st) return <Panel title="Storage and sites" note="Reading the settings." />;
  return (
    <>
      {!st.program_found && (
        <Panel title="The hosting program is missing" note="Put p2phost in the setup folder's native-bin, or use an installer that ships it. You can set the limits now and start later." />
      )}
      <AllLimitsPanel key={`all-${dir}`} dir={dir} ready={st.program_found} />
      <LendPanel key={dir} dir={dir} st={st} load={load} />
      <PublishPanel dir={dir} st={st} load={load} />
    </>
  );
}

/** The limits file of the whole computer (docs/configuration/lend-limits.md), and one button that pauses everything. */
function AllLimitsPanel({ dir, ready }: { dir: string; ready: boolean }) {
  const app = useApp();
  const [st, setSt] = useState<ipc.LendingStatus | null>(null);
  const [d, setD] = useState<LendDraft | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<LendDraft>) => setD((x) => x && { ...x, ...p });
  /** Reads the file. What the person typed stays, except at the first look. */
  const load = async (): Promise<ipc.LendingStatus | null> => {
    const r = await ipc.lendingStatus(dir);
    if (!r.ok) { app.fail(r.error); return null; }
    setSt(r.value);
    setD((x) => x ?? toLendDraft(r.value.limits));
    return r.value;
  };
  useEffect(() => { void load(); }, [dir]);
  if (!st || !d) return <Panel title="Limits for everything" note="Reading the limits." />;
  const write = async (limits: ipc.Lend, done: string) => {
    const r = await ipc.lendingSave(dir, limits);
    if (r.ok) app.say(done); else app.fail(r.error);
    await load();
  };
  const save = async () => {
    const b = fromLendDraft(d, st.limits);
    if (!b.ok) { app.fail(b.error); return; }
    setBusy(true);
    await write(b.limits, "Saved. Every program follows within 2 seconds.");
    setBusy(false);
  };
  const pause = async () => {
    setBusy(true);
    // The file as it is now, not the form: a pause must never save half-typed limits, nor undo a change made by hand.
    const now = await load();
    const paused = !now?.limits.paused;
    if (now?.problem) app.fail("Correct the limits below and save them first.");
    else if (now) await write({ ...now.limits, paused }, paused ? "Paused. Nothing new is lent; work that already runs may finish." : "Lending goes on within your limits.");
    setBusy(false);
  };
  const number = (label: string, hint: string, k: "keepFreeGib" | "storageGib" | "perDayGib" | "perSecondMib" | "jobs" | "cpu" | "ram" | "gpu") => (
    <Field label={label} hint={hint}><TextInput inputMode="decimal" value={d[k]} onChange={(e) => set({ [k]: e.target.value })} /></Field>
  );
  return (
    <Panel
      title="Limits for everything"
      note="One set of limits for every program here that gives something to other people. Each program keeps its own settings too; the stricter limit holds."
      actions={<Button variant={st.limits.paused ? "primary" : undefined} disabled={busy || !ready} onClick={() => void pause()}>{st.limits.paused ? "Go on lending" : "Pause all lending"}</Button>}
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        <Badge round tone={st.problem ? "err" : st.limits.paused ? "warn" : "muted"}>{st.problem ? "Stopped" : st.limits.paused ? "Paused" : st.saved ? "Limits set" : "No limits yet"}</Badge>
        {st.now && <span className="text-muted">{lendingText(st.now.refused)}{st.now.sent_today_bytes > 0 && ` ${bytesText(st.now.sent_today_bytes)} sent today.`}</span>}
      </div>
      {st.problem && <p className="m-0 text-[13px] text-err" role="alert">{st.problem}</p>}
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="p-0 text-[13px] font-semibold">What this computer may do for others</legend>
        {LEND_KINDS.map((k) => (
          <Checkbox key={k.id} label={k.label} hint={k.hint} checked={!d.off.includes(k.id)} onChange={(on) => set({ off: on ? d.off.filter((x) => x !== k.id) : [...d.off, k.id] })} />
        ))}
      </fieldset>
      <p className="m-0 text-[13px] text-muted">In every field, 0 means no limit here.</p>
      <div className="grid gap-3 md:grid-cols-4">
        {number("Processor, at most (%)", "No new job while the computer is busier than this.", "cpu")}
        {number("Memory, at most (%)", "No new job while more memory than this is in use.", "ram")}
        {number("Graphics card, at most (%)", "No new job while the card is busier than this.", "gpu")}
        {number("Jobs at once", "How many jobs a node runs at the same time.", "jobs")}
        {number("Always free on the drive (GiB)", "Nothing is stored for others below this.", "keepFreeGib")}
        {number("Storage for others (GiB)", "The most that others may fill.", "storageGib")}
        {number("Sent per day (GiB)", "All programs together.", "perDayGib")}
        {number("Sending speed (MiB per second)", "For each program.", "perSecondMib")}
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Hours for all lending (empty = always)" hint="One time per line, in this computer's time.">
          <TextArea className={AREA} rows={2} spellCheck={false} placeholder={"mon-fri 18:00-08:00\nsat,sun 00:00-24:00"} value={d.hours} onChange={(e) => set({ hours: e.target.value })} />
        </Field>
        <Field label="Gateways that you run yourself" hint="One id per line. Their work is yours, so it is not limited here. Never add somebody else's.">
          <TextArea className={AREA} rows={2} spellCheck={false} value={d.own} onChange={(e) => set({ own: e.target.value })} />
        </Field>
      </div>
      <div><Button disabled={busy || !ready} onClick={() => void save()}>Save limits for everything</Button></div>
    </Panel>
  );
}

/** The limits, and Start and Stop. */
function LendPanel({ dir, st, load }: { dir: string; st: ipc.HostingStatus; load: () => Promise<void> }) {
  const app = useApp();
  // The form keeps what the person typed; a refresh of the counts never changes it.
  const [d, setD] = useState<LimitsDraft>(() => toDraft(st.limits));
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<LimitsDraft>) => setD((x) => ({ ...x, ...p }));
  const row = <T,>(list: T[], i: number, p: Partial<T>): T[] => list.map((x, j) => (j === i ? { ...x, ...p } : x));
  const act = async (f: () => Promise<{ ok: true; value: unknown } | { ok: false; error: string }>, done: string) => {
    setBusy(true);
    const r = await f();
    if (r.ok) app.say(done); else app.fail(r.error);
    await load();
    setBusy(false);
    return r.ok;
  };
  const save = async () => {
    const b = fromDraft(d);
    if (!b.ok) { app.fail(b.error); return false; }
    return act(() => ipc.hostingSave(dir, b.limits), st.lending ? "Saved. The new limits hold now." : "Saved.");
  };
  const start = async () => { if (await save()) await act(() => ipc.hostingStart(dir), "This computer lends now, until you stop it or close the app."); };
  const pick = async () => {
    const r = await ipc.pickFolder("Choose a folder to lend");
    if (!r.ok) { app.fail(r.error); return; }
    if (r.value && !d.folders.some((f) => f.path === r.value)) set({ folders: [...d.folders, { path: r.value, gib: "20" }] });
  };
  return (
    <Panel
      title="Lend this computer"
      note="Keep other people's encrypted files and signed sites, within the limits you set here. Your own files are never read: everything is kept in a subfolder nexus-blocks."
      actions={st.lending
        ? <Button disabled={busy} onClick={() => void act(ipc.hostingStop, "Stopped. What is stored stays for the next start.")}>Stop lending</Button>
        : <Button variant="primary" disabled={busy || !st.program_found} onClick={() => void start()}>Start lending</Button>}
    >
      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        <Badge round tone={st.lending ? "ok" : "muted"}>{st.lending ? "Lending" : "Not lending"}</Badge>
        {st.usage && (
          <span className="text-muted">
            {bytesText(st.usage.folders.reduce((n, f) => n + f.used_bytes, 0))} stored, {bytesText(st.usage.sent_today_bytes)} sent today
            {!st.usage.open_now && ", closed now by your hours or today's limit"}
          </span>
        )}
        <Button onClick={() => void load()}>Refresh</Button>
      </div>
      {st.ended && <p className="m-0 text-[13px] text-err" role="alert">Lending stopped by itself. The messages below say why.</p>}
      {st.problem && <p className="m-0 text-[13px] text-err" role="alert">{st.problem}</p>}
      {st.usage && <Copy label="Key of this computer" value={st.usage.provider_key} />}
      {st.usage && <p className="m-0 text-[13px] text-muted">Give this key to people who want to store here. They write it as KEY@relay, or KEY@address:port on your own network.</p>}

      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="p-0 text-[13px] font-semibold">Folders to lend</legend>
        {d.folders.map((f, i) => {
          const u = st.usage?.folders.find((x) => x.path === f.path);
          return (
            <div key={f.path} className="flex flex-wrap items-center gap-2 text-[13px]">
              <span className="min-w-0 flex-1 break-all">{f.path}</span>
              {u && <span className="text-muted">{bytesText(u.used_bytes)} used{u.free_bytes >= 0 && `, ${bytesText(u.free_bytes)} free on the drive`}</span>}
              <TextInput className="max-w-24" inputMode="decimal" aria-label={`GiB of ${f.path}`} value={f.gib} onChange={(e) => set({ folders: row(d.folders, i, { gib: e.target.value }) })} />
              <span>GiB</span>
              <Button aria-label={`Do not lend ${f.path}`} onClick={() => set({ folders: d.folders.filter((_, j) => j !== i) })}>Remove</Button>
            </div>
          );
        })}
        <div><Button onClick={() => void pick()}>Add a folder</Button></div>
      </fieldset>

      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Always keep free (GiB)" hint="Nothing is written when a drive would have less free space than this.">
          <TextInput inputMode="decimal" value={d.keepFreeGib} onChange={(e) => set({ keepFreeGib: e.target.value })} />
        </Field>
        <Field label="Upload per day (GiB)" hint="0 means no limit. Set it when your line has a data limit.">
          <TextInput inputMode="decimal" value={d.perDayGib} onChange={(e) => set({ perDayGib: e.target.value })} />
        </Field>
        <Field label="Upload speed (MiB per second)" hint="For all uploads together. 0 means no limit.">
          <TextInput inputMode="decimal" value={d.perSecondMib} onChange={(e) => set({ perSecondMib: e.target.value })} />
        </Field>
      </div>

      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="p-0 text-[13px] font-semibold">People who may store here</legend>
        {d.owners.length === 0 && <p className="m-0 text-[13px] text-muted">Nobody yet. Ask a person you know for their publishing key.</p>}
        {d.owners.map((o, i) => (
          <div key={i} className="flex flex-wrap items-center gap-2 text-[13px]">
            <TextInput className="min-w-60 flex-1" aria-label={`Key of person ${i + 1}`} placeholder="publishing key, 64 characters" maxLength={80} value={o.key} onChange={(e) => set({ owners: row(d.owners, i, { key: e.target.value }) })} />
            <TextInput className="max-w-24" inputMode="decimal" aria-label={`GiB for person ${i + 1}`} value={o.gib} onChange={(e) => set({ owners: row(d.owners, i, { gib: e.target.value }) })} />
            <span>GiB</span>
            <Button aria-label={`Remove person ${i + 1}`} onClick={() => set({ owners: d.owners.filter((_, j) => j !== i) })}>Remove</Button>
          </div>
        ))}
        <div><Button onClick={() => set({ owners: [...d.owners, { key: "", gib: "10" }] })}>Add a person</Button></div>
      </fieldset>

      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Hours (empty = always)" hint="One time per line, in this computer's time.">
          <TextArea className={AREA} rows={3} spellCheck={false} placeholder={"mon-fri 18:00-08:00\nsat,sun 00:00-24:00"} value={d.hours} onChange={(e) => set({ hours: e.target.value })} />
        </Field>
        <Field label="Relays (no port forwarding needed)" hint="One address per line, at most 4. A relay passes on encrypted traffic and cannot read it.">
          <TextArea className={AREA} rows={3} spellCheck={false} placeholder="https://relay.example.org:443/pin/PIN" value={d.relays} onChange={(e) => set({ relays: e.target.value })} />
        </Field>
      </div>
      <Checkbox label="Try a direct path beside the relay" hint="Faster. The person you talk to can then see this computer's internet address." checked={d.holePunching} onChange={(x) => set({ holePunching: x })} />
      <Checkbox label="Show the sites I keep in a browser on this computer" checked={d.showSites} onChange={(x) => set({ showSites: x })} />
      <div className="flex flex-wrap items-center gap-2">
        <Button disabled={busy || !st.program_found} onClick={() => void save()}>Save limits</Button>
        <span className="text-[13px] text-muted">These limits are for storage and sites. The stricter of these and "Limits for everything" holds.</span>
      </div>
      {st.messages && (
        <details className="text-[13px]">
          <summary className="cursor-pointer">Newest messages</summary>
          <pre className="m-0 max-h-60 overflow-auto whitespace-pre-wrap rounded-lg bg-well p-2 text-xs">{st.messages}</pre>
        </details>
      )}
    </Panel>
  );
}

interface SiteRow { site: string; id: string; release: number; at: number; files: number; size: number }
interface ProviderList { copies: number; peers: string[]; relays?: string[] }

/** Publish: folder, release, preview, send. */
function PublishPanel({ dir, st, load }: { dir: string; st: ipc.HostingStatus; load: () => Promise<void> }) {
  const app = useApp();
  const confirm = useConfirm();
  const [ownerKey, setOwnerKey] = useState("");
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [prov, setProv] = useState<ProviderList>({ copies: 2, peers: [] });
  const [folder, setFolder] = useState("");
  const [name, setName] = useState("");
  const [onePage, setOnePage] = useState(false);
  const [days, setDays] = useState("180");
  const [found, setFound] = useState<Finding[]>([]);
  const [rep, setRep] = useState<Report[]>([]);
  const [add, setAdd] = useState<{ kind: "peer" | "relay"; text: string }>({ kind: "peer", text: "" });
  const [busy, setBusy] = useState("");

  /** Runs one action; the program's own message is shown when it fails. */
  const run = async (action: ipc.HostingAction, doing: string): Promise<ipc.HostingDone | null> => {
    setBusy(doing);
    const r = await ipc.hostingAction(dir, action);
    setBusy("");
    if (!r.ok) { app.fail(r.error); return null; }
    if (!r.value.ok) app.fail(r.value.message || "It failed.");
    return r.value;
  };
  const read = async () => {
    const [k, s, p] = [await run({ do: "init" }, "Reading"), await run({ do: "sites" }, "Reading"), await run({ do: "providers" }, "Reading")];
    if (k?.ok) setOwnerKey(String((k.data as { owner_key?: string }).owner_key ?? ""));
    if (s?.ok && Array.isArray(s.data)) setSites(s.data as SiteRow[]);
    if (p?.ok) setProv({ copies: 2, ...(p.data as object), peers: (p.data as ProviderList).peers ?? [] });
  };
  useEffect(() => { if (st.owner_ready && st.program_found) void read(); }, [dir, st.owner_ready, st.program_found]);

  const pick = async () => {
    const r = await ipc.pickFolder("Choose the folder of the site");
    if (!r.ok) { app.fail(r.error); return; }
    if (r.value) { setFolder(r.value); setFound([]); if (!name) setName(siteName(r.value)); }
  };
  const preview = async (site: string) => {
    setBusy("Opening the preview");
    const r = await ipc.hostingPreview(dir, site);
    setBusy("");
    if (r.ok) app.say("The preview is open in your browser. Only this computer can see it."); else app.fail(r.error);
    await load();
  };
  const publish = async (reviewed: string[]) => {
    const r = await run({ do: "publish", site: name.trim(), dir: folder, one_page: onePage, days: Math.trunc(Number(days)) || 0, reviewed }, "Making the release");
    if (!r) return;
    const f = findings(r);
    setFound(f);
    if (f.length > 0) app.fail("Nothing was published: the folder seems to hold keys or passwords. Look at the files below.");
    if (!r.ok) return;
    await read();
    await preview(name.trim());
  };
  const publishReviewed = async () => {
    const files = [...new Set(found.map((f) => f.file))];
    if (await confirm({ title: "Publish these files anyway?", yes: "I looked at them, make the release", danger: true,
      body: `A site is public. A key or password in it can be used by anyone, also after you remove it. Files: ${files.join(", ")}` })) await publish(files);
  };
  const send = async () => {
    if (!await confirm({ title: "Send the sites to your providers?", yes: "Send",
      body: `The newest release of every site goes to every provider on your list and can then be seen by anyone who has the address.` })) return;
    const r = await run({ do: "push" }, "Sending. A large site on a slow line takes a while");
    if (r) { setRep(reports(r)); if (r.ok) app.say("Every provider is up to date."); }
  };
  const change = async (a: ipc.HostingAction, done: string) => { const r = await run(a, "Saving"); if (r?.ok) { app.say(done); await read(); } return r?.ok === true; };
  const addIt = async () => {
    const t = add.text.trim();
    if (await change(add.kind === "peer" ? { do: "add_provider", peer: t } : { do: "add_relay", url: t }, "Added.")) setAdd({ ...add, text: "" });
  };

  if (!st.owner_ready) {
    return (
      <Panel title="Publish a site" note="Put a folder with a website on other people's computers. It is signed with your own key, so nobody can change it.">
        <div><Button variant="primary" disabled={!st.program_found || busy !== ""} onClick={() => void run({ do: "init" }, "Making your key").then(load)}>Set up publishing</Button></div>
        <p className="m-0 text-[13px] text-muted">This makes your secret key on this computer. Nothing is sent.</p>
      </Panel>
    );
  }
  return (
    <Panel title="Publish a site" note="First make a release and look at it in your own browser. Nothing leaves this computer until you press Send.">
      {ownerKey && <Copy label="Your publishing key" value={ownerKey} />}
      <p className="m-0 text-[13px] text-muted">
        Give this key to the people who lend you space. Back up the file owner.secret{st.home && <> in <span className="break-all">{st.home}</span></>}: without it you cannot change your sites, and whoever has it can.
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Folder of the site">
          <div className="flex gap-2">
            <TextInput readOnly value={folder} placeholder="a folder with index.html" />
            <Button onClick={() => void pick()}>Choose</Button>
          </div>
        </Field>
        <Field label="Name" hint="Small letters, digits and hyphens. Only you see it; the same name keeps the same address.">
          <TextInput value={name} maxLength={63} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Days until it ends (1 to 400)" hint="Publish again before then. A short time limits how long an old version can be shown.">
          <TextInput inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
        </Field>
        <Checkbox label="One-page app: unknown addresses show index.html" checked={onePage} onChange={setOnePage} />
      </div>
      {found.length > 0 && (
        <div className="flex flex-col gap-2 rounded-lg bg-err-soft p-3 text-[13px]" role="alert">
          <ul className="m-0 pl-5">{found.map((f, i) => <li key={i}>{f.file}, line {f.line}: {f.kind}</li>)}</ul>
          <div><Button onClick={() => void publishReviewed()}>I looked at these files</Button></div>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" disabled={busy !== "" || !folder || !name.trim()} onClick={() => void publish([])}>Make release and preview</Button>
        <Button disabled={busy !== "" || sites.length === 0 || prov.peers.length === 0} onClick={() => void send()}>Send to providers</Button>
        <Button disabled={busy !== "" || prov.peers.length === 0} onClick={() => void run({ do: "check" }, "Checking").then((r) => r && setRep(reports(r)))}>Check providers</Button>
        <span className="text-[13px] text-muted" aria-live="polite">{busy && `${busy}...`}</span>
      </div>
      {st.preview && (
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          <Copy label={`Preview of ${st.preview[0]}`} value={st.preview[1]} />
          <Button onClick={() => void ipc.hostingPreviewStop().then(load)}>Close preview</Button>
        </div>
      )}
      {sites.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {sites.map((s) => <SiteLine key={s.site} s={s} busy={busy !== ""} run={run} preview={preview} read={read} />)}
        </ul>
      )}
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="p-0 text-[13px] font-semibold">Your providers</legend>
        {prov.peers.length === 0 && <p className="m-0 text-[13px] text-muted">None yet. Add the key of a computer that lends you space.</p>}
        {prov.peers.map((p) => {
          const r = rep.find((x) => p.startsWith(x.provider));
          return (
            <div key={p} className="flex flex-wrap items-center gap-2 text-[13px]">
              <code className="min-w-0 break-all text-xs">{p}</code>
              {r && <Badge tone={r.ok ? "ok" : "err"}>{reportText(r)}</Badge>}
              <Button aria-label={`Remove provider ${p.slice(0, 8)}`} disabled={busy !== ""} onClick={() => void change({ do: "remove_provider", key: p.split("@")[0] }, "Removed. It keeps what it has until your release ends.")}>Remove</Button>
            </div>
          );
        })}
        {(prov.relays ?? []).map((r) => <div key={r} className="break-all text-[13px] text-muted">Relay {r}</div>)}
        <div className="flex flex-wrap items-center gap-2">
          <Select className={cx("max-w-40")} aria-label="What to add" value={add.kind} onChange={(e) => setAdd({ ...add, kind: e.target.value === "relay" ? "relay" : "peer" })}>
            <option value="peer">Provider</option>
            <option value="relay">Relay</option>
          </Select>
          <TextInput className="min-w-60 flex-1" aria-label="Address to add" placeholder={add.kind === "peer" ? "KEY@relay or KEY@address:port" : "https://relay.example.org:443/pin/PIN"} value={add.text} onChange={(e) => setAdd({ ...add, text: e.target.value })} />
          <Button disabled={busy !== "" || !add.text.trim()} onClick={() => void addIt()}>Add</Button>
          {(prov.relays ?? []).length > 0 && <Button disabled={busy !== ""} onClick={() => void change({ do: "remove_relays" }, "Relays removed.")}>Remove relays</Button>}
        </div>
      </fieldset>
    </Panel>
  );
}

/** One site: its address, its newest release, and going back to an older one. */
function SiteLine({ s, busy, run, preview, read }: {
  s: SiteRow; busy: boolean; preview: (site: string) => Promise<void>; read: () => Promise<void>;
  run: (a: ipc.HostingAction, doing: string) => Promise<ipc.HostingDone | null>;
}) {
  const app = useApp();
  const [old, setOld] = useState<{ seq: number; at: number }[] | null>(null);
  const history = async () => {
    const r = await run({ do: "releases", site: s.site }, "Reading");
    const l = (r?.data as { releases?: { seq: number; at: number }[] } | null)?.releases;
    if (r?.ok && Array.isArray(l)) setOld(l.slice(0, -1).reverse());
  };
  const back = async (seq: number) => {
    const r = await run({ do: "rollback", site: s.site, to: seq }, "Going back");
    if (r?.ok) { app.say(`Release ${seq} is the newest one again. Press Send to show it.`); setOld(null); await read(); }
  };
  return (
    <li className="flex flex-col gap-1.5 rounded-lg border border-line p-3 text-[13px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">{s.site}</span>
        <span className="text-muted">release {s.release}, {new Date(s.at * 1000).toLocaleString()}, {s.files} files, {bytesText(s.size)}</span>
        <Button disabled={busy} onClick={() => void preview(s.site)}>Preview</Button>
        <Button disabled={busy} onClick={() => void (old ? setOld(null) : history())}>{old ? "Hide older" : "Older releases"}</Button>
      </div>
      <Copy label="Site address" value={s.id} />
      <span className="text-muted">Visitors open it as this address, a dot, and the provider's own web name.</span>
      {old?.length === 0 && <span className="text-muted">There is no older release.</span>}
      {old?.map((r) => (
        <div key={r.seq} className="flex flex-wrap items-center gap-2">
          <span>Release {r.seq}, {new Date(r.at * 1000).toLocaleString()}</span>
          <Button disabled={busy} onClick={() => void back(r.seq)}>Go back to this</Button>
        </div>
      ))}
    </li>
  );
}
