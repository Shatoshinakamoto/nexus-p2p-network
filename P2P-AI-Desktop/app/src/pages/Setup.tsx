/**
 * pages/Setup.tsx -- the first page of the app, moved into the new look without changing what it does (phase R1):
 * the setup folder (written from the files the app carries, or a chosen folder), the Docker and Ollama line, the join file import (Node), one control per options-list
 * entry, Replace, Show command, Set up, Start, Stop, Status and the live log.
 *
 * Trust boundary: option labels, hints and choices come from deploy/volunteer/options.json after the Rust core
 * checked it; setup and Docker output comes from Rust, already masked and bounded. Everything is rendered as React
 * text, never as HTML (CWE-79, ASVS V5.3.3). The person's input is checked again in Rust before setup runs (CWE-20).
 * Security: an option with `opens` is confirmed twice before Show command or Set up, as before (NIST CM-7); a changed
 * value must be confirmed again (state.tsx). The live log keeps the newest LIVE_LINES lines only (CWE-400).
 * Minimum hardware (docs/features/hardware-gating.md, 2026-12-06): the page reads this computer's facts once per
 * setup folder; options and choice values it cannot run are greyed out with the requirement that fails and why, and
 * when Docker or Podman cannot run at all the choices and Set up are greyed out with an explanation. Values that do
 * not fit are put back to their defaults (fitToHardware) and dropped from the request (toRequest); the Rust shell
 * refuses them again before setup runs.
 * Dependencies: react 19.3.1, the app's ui components, model.ts and ipc.ts.
 */
import { useEffect, useRef, useState } from "react";
import * as ipc from "../ipc.ts";
import { baseShortfalls, choiceShortfalls, effective, enabled, fitToHardware, fromInput, hostText, layout, LIVE_LINES, LiveLog, needsConfirmation, optionShortfalls, parseList, presetsOf, recommendedValues, selectAllIds, warningsFor, toRequest, type Facts, type OptionDef, type OptionsList, type Value } from "../model.ts";
import { liveCompose } from "../live.ts";
import { useApp } from "../state.tsx";
import { ROLES, runText, type Role } from "../view.ts";
import { Badge, Button, Checkbox, Field, Panel, Select, TextInput, cx } from "../components/ui/index.tsx";
import { modelChoices, optionChoices, optionFileKind } from "../easy.ts";
import { useModels } from "../useModels.ts";
import { ComboInput, NumberInput, PathInput } from "../components/ui/pickers.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";
import { SetupDetails } from "../components/SetupDetails.tsx";
import { skippedReason, VirtHelp } from "../components/VirtHelp.tsx";
import { WinJobs } from "../components/WinJobs.tsx";
import { BuiltinSandbox } from "../components/BuiltinSandbox.tsx";
import { HardwareCheck, HardwareNote } from "../components/HardwareCheck.tsx";

/** The container engine (Docker or Podman) and Ollama line, checked when the window opens and on every Open. */
export function HostLine() {
  const { host } = useApp();
  if (!host) return <p className="m-0 text-[13px] text-muted" aria-live="polite">Checking this computer for Docker or Podman, and Ollama...</p>;
  return (
    <p className="m-0 flex items-start gap-2 text-[13px]" aria-live="polite">
      <span className={cx("mt-1.5 size-2 shrink-0 rounded-full", host.docker ? "bg-ok" : "bg-err")} aria-hidden="true" />
      <span>{hostText(host.docker, host.ollama, host.engine)}</span>
    </p>
  );
}

/** Text, number, list, file and secret options: typed freely, stored when the field loses focus. */
function OptionText({ o, value, disabled, onCommit }: { o: OptionDef; value: string; disabled: boolean; onCommit: (raw: string) => void }) {
  // A local draft, so trimming (fromInput) never eats a space while the person is still typing.
  const [draft, setDraft] = useState(value);
  useEffect(() => setDraft(value), [value]);
  const app = useApp();
  const { sources, load } = useModels(app.dir.trim(), app.role !== "node");
  const commit = () => { if (draft !== value) onCommit(draft); };
  // A pick or a step is finished at once; typed text is committed when the person leaves the field.
  const isPick = (t: string, list: readonly { value: string }[]) => list.some((c) => c.value === t);
  if (o.type === "secret" || o.type === "file") {
    // SECURITY: only the path is held here; Rust reads the file, and a secret's contents never reach the page (CWE-522).
    return <PathInput kind={optionFileKind(o.id)} title={o.label} onProblem={app.fail} value={draft} disabled={disabled} placeholder="full path of the file"
      onChange={setDraft} onPick={onCommit} onBlur={commit} />;
  }
  const choices = optionChoices(o, { cpus: app.hw?.cpus ?? null });
  if (o.type === "number") {
    return <NumberInput min={o.range?.min} max={o.range?.max} choices={choices} value={draft} disabled={disabled} onBlur={commit}
      onChange={(t) => { setDraft(t); if (isPick(t, choices) || Math.abs(Number(t) - Number(draft)) === 1) onCommit(t); }} />;
  }
  if (o.id === "models") {
    return <ComboInput multi choices={modelChoices(sources)} onOpen={load} value={draft} disabled={disabled} placeholder="empty: picked for this computer" onChange={setDraft} onBlur={commit} />;
  }
  if (choices.length > 0) {
    return <ComboInput choices={choices} value={draft} disabled={disabled} onBlur={commit} onChange={(t) => { setDraft(t); if (isPick(t, choices)) onCommit(t); }} />;
  }
  return <TextInput type="text" value={draft} disabled={disabled} onChange={(e) => setDraft(e.target.value)} onBlur={commit} />;
}

/**
 * ADR-032 phase 5: "Use P2P-AI-Stuns" beside the TandemForge preset. The value is up to four servers from the master's
 * signed list, verified in Rust (ipc.masterStuns); the button appears only when that list is verified and not empty,
 * and the value then goes through the same pattern, confirmation and Rust checks as a typed one (CWE-20).
 */
function StunsPreset({ disabled, onPick }: { disabled: boolean; onPick: (v: string) => void }) {
  const { dir, list } = useApp();
  const [preset, setPreset] = useState("");
  useEffect(() => {
    const d = dir.trim();
    if (!d) return;
    void ipc.masterStuns(d).then((r) => setPreset(r.ok && r.value.state === "ok" ? r.value.preset : ""));
  }, [dir]);
  const re = list?.patterns.stun_list ? new RegExp(list.patterns.stun_list) : null;
  if (!preset || !re || !re.test(preset)) return null;
  return <Button className="min-h-7 px-2" disabled={disabled} title={`Servers listed by the P2P-AI master: ${preset}`} onClick={() => onPick(preset)}>Use P2P-AI-Stuns</Button>;
}

function OptionControl({ o }: { o: OptionDef }) {
  const { list, values, setValue, hw, hwOverride } = useApp();
  if (!list) return null;
  const current = effective(o, values);
  // Greyed out when this computer lacks the option's minimum hardware; the note below says which part and why.
  const short = optionShortfalls(list, o, hw, values);
  // "Show anyway" keeps the note (as a warning) but leaves the control usable.
  const off = !enabled(list, o, values) || (!hwOverride && short.length > 0 && current === o.default);
  const hwNote = <HardwareNote need={o.hardware} shortfalls={short} overridden={hwOverride} />;
  // Choice values this computer cannot run: disabled in the list, and explained under it.
  const badChoices = (o.choices ?? [])
    .map((c) => ({ c, s: choiceShortfalls(list, o, c.value, hw, values) }))
    .filter((x) => x.s.length > 0);
  const set = (raw: string | boolean) => setValue(o.id, fromInput(o, raw));
  const tag = o.experimental ? <Badge tone="info">Experimental</Badge> : null;
  const opens = o.opens && !off && current !== o.default
    ? <span className="text-xs leading-snug text-warn">Opens: {o.opens} You will be asked to confirm.</span>
    : null;
  // ADR-032: e.g. the cost of opting out of the master gateway, shown as text while that value is chosen.
  const warns = off ? [] : warningsFor(o, current);
  const warnLines = warns.length > 0
    ? <>{warns.map((w) => <span key={w} role="note" className="text-xs leading-snug text-warn">{w}</span>)}</>
    : null;

  if (o.type === "bool") {
    return <div className={cx("flex flex-col gap-1", short.length > 0 && "opacity-80")}><Checkbox label={o.label} hint={o.hint} checked={current === true} disabled={off} onChange={set} extra={tag} />{hwNote}{opens}{warnLines}</div>;
  }
  return (
    <div className="flex flex-col gap-1">
      <Field label={<>{o.label}{tag}</>} hint={o.hint}>
        {o.type === "choice" ? (
          <Select value={String(current)} disabled={off} onChange={(e) => set(e.target.value)}>
            {(o.choices ?? []).map((c) => {
              // SECURITY: a value this computer cannot run cannot be picked (the shell refuses it again).
              const bad = badChoices.some((x) => x.c.value === c.value);
              return <option key={c.value} value={c.value} title={c.hint} disabled={bad && !hwOverride && c.value !== current}>{c.label}{bad ? (hwOverride ? " (below this computer)" : " (not on this computer)") : ""}</option>;
            })}
          </Select>
        ) : (
          <OptionText o={o} value={String(current)} disabled={off} onCommit={set} />
        )}
      </Field>
      {/* ADR-032 phase 1: preset buttons (e.g. "Use TandemForge template") fill the field with a checked value; the
          value goes through the same confirmation and Rust checks as a typed one (CWE-20). */}
      {presetsOf(list, o).length > 0 && (
        <div className="flex flex-wrap gap-2">
          {presetsOf(list, o).map((p) => (
            <Button key={p.label} className="min-h-7 px-2" disabled={off} title={p.hint} onClick={() => set(p.value)}>{p.label}</Button>
          ))}
          {o.id === "stun-servers" && <StunsPreset disabled={off} onPick={(v) => set(v)} />}
          {current !== o.default && <Button className="min-h-7 px-2" disabled={off} onClick={() => set(String(o.default))}>Clear</Button>}
        </div>
      )}
      {hwNote}
      {badChoices.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted">Why {badChoices.length === 1 ? "one choice is" : `${badChoices.length} choices are`} greyed out</summary>
          <div className="mt-1 flex flex-col gap-1">
            {badChoices.map(({ c, s }) => <HardwareNote key={c.value} title={c.label} need={c.hardware} shortfalls={s} />)}
          </div>
        </details>
      )}
      {opens}
      {warnLines}
    </div>
  );
}

/** Labels of the options that fitToHardware put back to their defaults, for the message bar. */
function resetText(list: OptionsList, ids: string[]): string {
  if (ids.length === 0) return "";
  const names = ids.map((id) => list.options.find((o) => o.id === id)?.label ?? id);
  return ` Left out because this computer cannot run them: ${names.join(", ")} (the greyed-out choices say why).`;
}

/** The Ollama panel: whether Ollama answers on this computer, and what the app can do about it. */
function OllamaPanel({ status, note, onRefresh, onInstall }: {
  status: ipc.OllamaStatus | null;
  note: string;
  onRefresh: () => void;
  onInstall: () => void;
}) {
  if (!status) {
    return <p className="m-0 text-[13px] text-muted" aria-live="polite">Checking Ollama on this computer...</p>;
  }
  const state = status.installed
    ? <Badge tone="ok">{status.version ? `Ollama ${status.version}` : "Ollama"}</Badge>
    : <Badge tone={status.can_install ? "warn" : "muted"}>Not installed</Badge>;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <span className="font-semibold">Ollama</span>
        {state}
        <span className="text-muted">
          {status.installed
            ? "Answers on 127.0.0.1:11434; a node uses it first."
            : status.can_install
              ? "Not installed. This app can install Ollama's own installer on this computer."
              : "Not installed. This app installs it only on Windows and Linux."}
        </span>
      </div>
      {note && <p className="m-0 text-[13px]" aria-live="polite">{note}</p>}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" disabled={!status.can_install} title={status.can_install ? "Download, check and run Ollama's installer" : "Only Windows and Linux can be installed by the app"} onClick={onInstall}>Install Ollama</Button>
        {status.can_install
          ? <Button onClick={onRefresh}>Check again</Button>
          : <a href={status.download_url} rel="noreferrer" className="inline-flex min-h-9 items-center rounded-lg border border-line px-3 text-[13px] text-fg hover:bg-hover">Download Ollama instead</a>}
      </div>
    </div>
  );
}

export function SetupPage() {
  const app = useApp();
  const ask = useConfirm();
  const [joinPath, setJoinPath] = useState("");
  // ADR-057 NB4: the built-in sandbox panel, shown by itself when no container engine answers.
  const [showBuiltin, setShowBuiltin] = useState(false);
  const host = app.host;
  const [ollama, setOllama] = useState<ipc.OllamaStatus | null>(null);
  const [ollamaNote, setOllamaNote] = useState("");
  const refreshOllama = async () => {
    const r = await ipc.ollamaStatus();
    if (r.ok) setOllama(r.value);
  };
  useEffect(() => { void refreshOllama(); }, []);
  const installOllama = async () => {
    if (!ollama?.can_install) return;
    const ok = await ask({
      title: "Install Ollama on this computer?",
      body: "The app downloads Ollama's own installer for this operating system (version 0.40.21), checks its SHA-256 against the pinned value, and runs it. On Linux your desktop will ask for your password; that is the operating system's own prompt. This computer is not sandboxed, and Ollama will listen on 127.0.0.1:11434. Continue?",
      yes: "Install",
    });
    if (!ok) return;
    setOllamaNote("Installing. This can take a minute or two.");
    const r = await ipc.ollamaInstall();
    setOllamaNote(r.ok ? r.value : r.error);
    await refreshOllama();
  };
  const logBox = useRef<HTMLPreElement>(null);
  const dir = app.dir.trim();

  // This computer's hardware (docs/features/hardware-gating.md). Kept in a ref too, so open() fits the values it
  // loads with the facts already read; facts that arrive later fit the values on the page then.
  const hwRef = useRef<Facts | null>(app.hw);
  const dirRef = useRef(dir);
  dirRef.current = dir;
  // The facts that gate choices: none while Show anyway is on (shortfall notes still use app.hw).
  const gateFacts = app.hwOverride ? null : app.hw;
  const overrideRef = useRef(app.hwOverride);
  overrideRef.current = app.hwOverride;
  // With Show anyway on, nothing is put back to its default.
  const fit = (list: OptionsList, values: Record<string, Value>) => fitToHardware(list, overrideRef.current ? null : hwRef.current, values);
  const readHardware = async (refresh: boolean) => {
    const asked = dir;
    const r = await ipc.hardwareFacts(asked, refresh);
    if (!r.ok) return; // unknown facts block nothing; setup.sh still makes its own checks
    if (asked !== dirRef.current) return; // a newer folder was chosen meanwhile; its own read wins
    hwRef.current = r.value;
    app.setHw(r.value);
    if (app.list && !overrideRef.current) {
      const f = fitToHardware(app.list, r.value, app.values);
      if (f.reset.length > 0) {
        // Only the reset ids, so values chosen since this closure was made are kept.
        app.mergeValues(Object.fromEntries(f.reset.map((id) => [id, f.values[id]])));
        app.say(resetText(app.list, f.reset).trim());
      }
    }
  };
  // Only once the setup folder is known: free disk is read on its drive, and an earlier read for the app's own folder
  // could otherwise land after this one (seen on the PC: C: instead of D:).
  useEffect(() => { if (dir) void readHardware(false); }, [dir]);
  // Bumped after Open and Set up so "Sign-ins and keys" reads the folder again.
  const [infoRev, setInfoRev] = useState(0);

  const refreshHost = async () => {
    const h = await ipc.checkHost();
    if (h.ok) app.setHost(h.value);
  };

  const open = async (folder: string = dir) => {
    const dir = folder.trim();
    const text = await ipc.loadOptions(dir);
    if (!text.ok) return app.fail(text.error);
    let list;
    try {
      list = parseList(text.value);
    } catch (e) {
      return app.fail(String(e));
    }
    app.setList(list);
    setInfoRev((n) => n + 1);
    void refreshHost(); // Open checks this computer again (for example after Docker was started)
    // An existing setup in this folder: show its choices instead of the defaults (read back from .env in Rust, each
    // value already checked against the options list).
    const now = await ipc.currentSetup(dir);
    if (!now.ok) return app.fail(now.error);
    if (now.value) {
      const r = now.value.role;
      // SECURITY: the role picks which controls show; only the three known roles are accepted (CWE-20).
      if ((ROLES as readonly string[]).includes(r)) app.setRole(r as Role);
      const f = fit(list, now.value.values);
      app.replaceValues(f.values);
      app.say("This folder already has a setup; the form shows its current choices. Change what you need, tick Replace " +
        "the existing setup files and press Set up." +
        (r === "node" && now.value.values.join !== "auto" ? " For a node, import the join file again first." : "") +
        resetText(list, f.reset));
    } else {
      // A new setup starts from the all-in-one layout, minus what this computer cannot run; the person can untick
      // anything.
      const f = fit(list, recommendedValues(list));
      app.replaceValues(f.values);
      app.say("Options loaded with the recommended all-in-one choices. Hover over a setting to see what it does." + resetText(list, f.reset));
    }
  };

  // The setup files the app carries (docs/features/bundled-setup.md): written to the data folder when the window
  // opens, so a volunteer never has to find a deploy/volunteer folder. Keys, certificates and .env made by an earlier
  // Set up stay as they are; an app update only refreshes the files it carries.
  const [folder, setFolder] = useState<ipc.SetupFolderInfo | null>(null);
  const [showManual, setShowManual] = useState(false);
  // Why setup left the Windows VM out on its last run (setup.sh --windows-auto), or null.
  const [winSkipped, setWinSkipped] = useState<string | null>(null);

  /** Writes the carried files (root: null = folder in use; a path = the person's choice) and opens the result. */
  const useFolder = async (root: string | null, useDefault = false) => {
    const r = await ipc.prepareSetup(root, useDefault);
    if (!r.ok) return app.fail(r.error);
    const info = await ipc.setupFolderInfo();
    if (info.ok) setFolder(info.value);
    app.setDir(r.value.setup_dir);
    await open(r.value.setup_dir);
    const kept = r.value.kept_local.length > 0
      ? ` Files you had edited were kept beside the new ones: ${r.value.kept_local.join(", ")}.`
      : "";
    app.say((r.value.first_run
      ? `Setup files written to ${r.value.root}. Keys, certificates and settings from Set up will be saved there too.`
      : r.value.written > 0
        ? `Setup files in ${r.value.root} updated (${r.value.written} changed); your keys, certificates and settings were kept.`
        : `Using the setup files in ${r.value.root}.`) + kept + " Hover over a setting to see what it does.");
  };

  const chooseFolder = async () => {
    const picked = await ipc.pickFolder("Choose a folder for the P2P-AI setup files, keys and certificates");
    if (!picked.ok) return app.fail(picked.error);
    if (picked.value) await useFolder(picked.value);
  };

  useEffect(() => {
    // Only on the first window open, and only when no folder was typed yet.
    if (!app.dir.trim()) void useFolder(null);
  }, []);

  const importJoin = async () => {
    const got = await ipc.importJoin(joinPath.trim());
    if (!got.ok) return app.fail(got.error);
    app.mergeValues(got.value);
    app.say("Join file imported. The token is kept in the app's private folder; you can delete the file you received.");
  };

  /**
   * Asks twice for every changed option that opens something.
   * @returns the confirmed set to send, or null when the person said no
   */
  const confirmOpens = async (): Promise<Set<string> | null> => {
    if (!app.list) return null;
    const done = new Set(app.confirmed);
    for (const o of needsConfirmation(app.list, app.values, done)) {
      const msg = `${o.label}: ${o.opens}`;
      if (!(await ask({ title: "This choice opens something", body: msg, yes: "Continue" }))) return null;
      if (!(await ask({ title: "Are you sure?", body: msg, yes: "Yes, open it" }))) return null;
      done.add(o.id);
      app.confirm(o.id);
    }
    return done;
  };

  const preview = async () => {
    const done = await confirmOpens();
    if (!done || !app.list) return;
    const args = await ipc.previewCommand(dir, { ...toRequest(app.list, app.role, app.values, done, app.force, gateFacts), hardware_override: app.hwOverride });
    if (!args.ok) return app.fail(args.error);
    app.setLog(["setup.sh", ...args.value].join(" "));
  };

  /** Keeps the log box on the newest line unless the person scrolled up to read (within 40 px counts as following). */
  const follow = () => {
    const box = logBox.current;
    const at = !box || box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    if (at) requestAnimationFrame(() => { if (logBox.current) logBox.current.scrollTop = logBox.current.scrollHeight; });
  };

  /**
   * Runs setup with the form's choices. force: replace the existing files whatever the checkbox says (Find again).
   * Security: the same confirmation of every choice that opens something, and the same request builder, as Set up.
   */
  const run = async (force = app.force) => {
    const done = await confirmOpens();
    if (!done || !app.list) return;
    app.setLog("Setting up. This can take several minutes the first time.");
    const live = new LiveLog(LIVE_LINES);
    let skipped: string | null = null;
    const r = await ipc.runSetup(dir, { ...toRequest(app.list, app.role, app.values, done, force, gateFacts), hardware_override: app.hwOverride }, (line) => {
      skipped = skippedReason(line) ?? skipped; // read from every streamed line, since the final output is capped
      app.setLog(live.push(line));
      follow();
    });
    setInfoRev((n) => n + 1); // setup may have made new secrets, even when it failed later
    if (!r.ok) return app.fail(r.error);
    setWinSkipped(skipped);
    app.setLog(runText(r.value));
  };

  const docker = async (what: "start" | "stop" | "status") => {
    // Start and Stop stream Docker's lines into the live log (redesign R2); Status is quick and returns at once.
    if (what !== "status") { await liveCompose(app, what, follow); return; }
    const r = await ipc.status(dir);
    if (!r.ok) return app.fail(r.error);
    app.setLog(runText(r.value));
  };

  const groups = app.list ? layout(app.list, app.role) : [];
  // When Docker or Podman cannot run here at all, the choices and Set up are greyed out with the reason.
  const base = app.list ? baseShortfalls(app.list, app.hw, app.values) : [];
  const blocked = base.length > 0 && !app.hwOverride;
  // Anything greyed out anywhere: the baseline, an option, or one value of a choice (Show anyway is offered then).
  const anyShort = !!app.list && (base.length > 0 || app.list.options.some((o) => o.roles.includes(app.role) && (
    optionShortfalls(app.list!, o, app.hw, app.values).length > 0
    || (o.choices ?? []).some((c) => choiceShortfalls(app.list!, o, c.value, app.hw, app.values).length > 0))));
  /** Turns Show anyway on (after one confirmation) or off. */
  const setOverride = async (on: boolean) => {
    if (on && !(await ask({
      title: "Show choices this computer looks too small for?",
      body: "The app read this computer's memory, processor, disk, virtualization and GPUs, and greyed out what they fall short for. Show anyway lets you pick those choices; setup may then fail or run slowly. Use it when a reading is wrong. It is not saved.",
      yes: "Show anyway",
    }))) return;
    app.setHwOverride(on);
  };
  const winShort = app.list ? optionShortfalls(app.list, app.list.options.find((o) => o.id === "windows") ?? app.list.options[0], app.hw, app.values) : [];
  const virtOff = [...base, ...winShort].some((s) => s.what === "virtualization");

  return (
    <>
      <Panel title="Setup folder" note="The app carries its setup files and writes them here. Set up saves this computer's keys, certificates and settings in the same folder, so back it up.">
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Folder" hint="Where the setup files, keys, certificates and settings live. Choose folder picks another one: it must be empty or one the app used before." className="min-w-[260px] flex-1">
            <TextInput className="font-mono" value={folder?.root ?? ""} readOnly placeholder="writing the setup files..." />
          </Field>
          <Button onClick={() => void chooseFolder()}>Choose folder</Button>
          {folder?.chosen && <Button onClick={() => void useFolder(null, true)} title={`Go back to ${folder.default_root}`}>Use default</Button>}
        </div>
        {folder && <p className="m-0 text-xs text-muted">Setup files version {folder.bundle_id.slice(0, 12)} ({folder.files} files) · <button type="button" className="underline" onClick={() => setShowManual((s) => !s)}>{showManual ? "Hide" : "Use a deploy/volunteer folder from a source checkout instead"}</button></p>}
        {showManual && (
          <div className="flex flex-wrap items-end gap-2">
            <Field label="Source checkout folder" hint="For developers: the deploy/volunteer folder of a P2P-AI checkout or release archive." className="min-w-[260px] flex-1">
              <TextInput className="font-mono" value={app.dir} onChange={(e) => app.setDir(e.target.value)} placeholder="the deploy/volunteer folder of a checkout" />
            </Field>
            <Button onClick={() => void open()}>Open</Button>
          </div>
        )}
        <HostLine />
        <HardwareCheck facts={app.hw} base={base} need={app.list?.hardware} onRefresh={() => void readHardware(true)} anyShort={anyShort} override={app.hwOverride} onOverride={(on) => void setOverride(on)} />
        <OllamaPanel status={ollama} note={ollamaNote} onRefresh={() => void refreshOllama()} onInstall={() => void installOllama()} />
      </Panel>

      {/* ADR-037 P4: a node that found its gateway itself picks again with the same directories (setup --join auto
          with Replace); the old gateway's address, key and pin are not kept (they came from its advert). */}
      {app.role === "node" && app.values.join === "auto" && (
        <Panel title="Gateway found for you" note="Setup picked the fastest open gateway once and locked this node to it, checking it against its signed advert. Find again looks in the same directories and picks anew; the containers then need Start.">
          <div>
            <Button onClick={() => void run(true)} title="Run setup again with Replace: a new one-shot pick in the discovery directories">Find again</Button>
          </div>
        </Panel>
      )}

      {app.role === "node" && app.values.join !== "auto" && (
        <Panel title="Join a gateway" note="Import the join file your gateway operator sent you. It fills in the gateway's address, key and pin; the token stays in the app's private folder.">
          <div className="flex flex-wrap items-end gap-2">
            <Field label="Join file" className="min-w-[260px] flex-1">
              <PathInput kind="join" title="Choose the join file" onProblem={app.fail} value={joinPath} onChange={setJoinPath} placeholder="full path of the join file from your gateway" />
            </Field>
            <Button onClick={() => void importJoin()}>Import</Button>
          </div>
        </Panel>
      )}

      <Panel title="Choices for this computer" actions={app.list ? <span className="text-xs text-muted">Hover any choice for what it does</span> : null}>
        {!app.list && <p className="m-0 text-[13px] text-muted">Writing the setup files and loading the choices...</p>}
        {groups.map((g) => (
          // SECURITY: a disabled fieldset disables every control in it, so nothing can be chosen while the computer
          // is below the setup's minimum (the shell refuses Set up then too).
          <fieldset key={g.id} disabled={blocked} aria-disabled={blocked} className={cx("m-0 flex flex-col gap-3 rounded-[10px] border border-line px-4 pb-4 pt-3.5", blocked && "pointer-events-none select-none opacity-40 blur-[1px]")}>
            <legend className="px-1.5 text-[13px] font-semibold">{g.label}</legend>
            {g.select_all && app.list && (
              <div>
                <Button onClick={() => { for (const id of selectAllIds(app.list!, app.role, g.id)) app.setValue(id, true); }} aria-label={`Select all: ${g.label}`}>Select all</Button>
              </div>
            )}
            <div className="grid grid-cols-[repeat(auto-fill,minmax(260px,1fr))] gap-x-[18px] gap-y-3.5">
              {g.options.map((o) => <OptionControl key={o.id} o={o} />)}
            </div>
          </fieldset>
        ))}
      </Panel>

      <Panel>
        <div className="flex flex-wrap items-center gap-2">
          <div className="mr-auto">
            <Checkbox label="Replace the existing setup files" hint="Write new settings and keys over the ones already in this folder." checked={app.force} onChange={app.setForce} />
          </div>
          <Button onClick={() => void preview()}>Show command</Button>
          <Button variant="primary" disabled={blocked} title={blocked ? "This computer is below the setup's minimum hardware; see This computer above" : undefined} onClick={() => void run()}>Set up</Button>
          <Button disabled={blocked} onClick={() => void docker("start")}>Start</Button>
          <Button onClick={() => void docker("stop")}>Stop</Button>
          <Button onClick={() => void docker("status")}>Status</Button>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-semibold text-muted">Live log · secrets masked</span>
          <pre ref={logBox} aria-live="polite" className="m-0 max-h-[280px] min-h-[140px] overflow-auto whitespace-pre-wrap rounded-lg bg-well p-3 font-mono text-xs leading-relaxed">{app.log}</pre>
        </div>
      </Panel>

      {app.list && (winSkipped || app.values.windows === true || virtOff) && <VirtHelp reason={winSkipped} />}

      {/* ADR-037 P2: Codex set up and the runner, when Windows jobs run on this computer (re-read after Set up). */}
      {app.list && dir && app.values["windows-jobs"] === "codex-elevated" && <WinJobs key={infoRev} dir={dir} />}

      {/* ADR-057 NB4 (owner's rule N5): no Docker or Podman answering means the built-in sandbox; with one, the
          person can still choose it. */}
      {app.list && dir && ((host && !host.docker) || showBuiltin) && <BuiltinSandbox dir={dir} />}
      {app.list && dir && host?.docker && !showBuiltin && (
        <div><Button onClick={() => setShowBuiltin(true)}>Use the built-in sandbox instead of Docker</Button></div>
      )}

      {app.list && <SetupDetails rev={infoRev} />}
    </>
  );
}
