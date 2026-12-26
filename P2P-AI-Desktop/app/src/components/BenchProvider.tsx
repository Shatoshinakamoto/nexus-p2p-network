/**
 * components/BenchProvider.tsx -- the Network page's "Benchmark provider" card (docs/features/benchmark-desktop-kit.md,
 * plan rows NBS-40 and NBS-42).
 *
 * Purpose: lets this computer score public Hugging Face models for a gateway: address, API key, Start and Stop, and what
 * the provider says. An app whose installer carries no benchmark programs says so in one line.
 * Trust boundary: every value comes from Rust (bench_cmds.rs), and Rust checks every value sent back again. The log
 * holds names from the gateway and from Hugging Face, so it is shown as React text only (CWE-79).
 * Security: nothing runs before the person presses Start. A typed key goes to Rust once, is cleared here at once and
 * never comes back (CWE-522); it is typed in a password field.
 * Dependencies: react 19.3.1, ipc.ts and the app's ui components.
 */
import { useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { Badge, Button, Field, Panel, TextInput } from "./ui/index.tsx";

const TITLE = "Benchmark provider";
const NOTE =
  "Off until you press Start. Then this computer asks the gateway for benchmark jobs. For each job it downloads a public " +
  "model from huggingface.co, lets it answer test questions on the processor (never on the graphics card), sends the signed " +
  "score to the gateway and deletes the model. It runs behind your other programs and stops when you close this app.";

const STATES = {
  stopped: ["muted", "Stopped"],
  running: ["ok", "Running"],
  busy: ["info", "Starting or stopping"],
} as const;

/** The card. Renders nothing until the first answer from Rust. */
export function BenchProvider() {
  const app = useApp();
  const dir = app.dir.trim();
  const [status, setStatus] = useState<ipc.BenchStatus | null>(null);
  const [draft, setDraft] = useState<ipc.BenchSettings | null>(null); // null until the person changes a field
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);

  /** Reads the state again; keeps the last one when Rust cannot answer. */
  const load = async () => {
    const r = await ipc.benchStatus(dir);
    if (r.ok) setStatus(r.value);
    else app.fail(r.error);
  };
  useEffect(() => {
    setStatus(null);
    setDraft(null);
    void load();
  }, [dir]);
  // The log is read every 3 s, only while there is something to follow and this page is open.
  const active = busy || (status !== null && status.state !== "stopped");
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [active, dir]);

  if (!status) return null;
  if (!status.kit) {
    const why = status.kit_error
      ? `The benchmark programs can't be used: ${status.kit_error}.`
      : "This version of the app comes without the benchmark programs.";
    return <Panel title={TITLE} note={`${why} With them, this computer can score public Hugging Face models for a gateway.`} />;
  }

  // A setup with its own gateway starts with that address.
  const form = draft ?? { ...status.settings, gateway_url: status.settings.gateway_url || status.local_gateway };
  const patch = (next: Partial<ipc.BenchSettings>) => setDraft({ ...form, ...next });
  const state = busy ? "busy" : status.state;
  const fixed = state !== "stopped"; // changes count from the next start
  const hasKey = status.key_saved && form.gateway_url === status.settings.gateway_url; // Rust keeps a key to its gateway

  /** Runs one change after the other until one fails, then reads the state again. */
  const run = async (steps: (() => Promise<ipc.Outcome<unknown>>)[], done: string) => {
    setBusy(true);
    let error = "";
    for (const step of steps) {
      const r = await step();
      if (!r.ok) { error = r.error; break; }
    }
    await load();
    setBusy(false);
    if (error) app.fail(error);
    else app.say(done);
  };
  const start = () => run([
    async () => {
      const r = await ipc.benchSave(dir, form, key.trim() || null);
      if (r.ok) { setKey(""); setDraft(null); }
      return r;
    },
    () => ipc.benchStart(dir),
  ], "The benchmark provider is running.");
  const pick = async () => {
    const r = await ipc.pickFolder("Folder for models while a job runs");
    if (!r.ok) app.fail(r.error);
    else if (r.value) patch({ work_dir: r.value });
  };

  const [tone, word] = STATES[state];
  const tests = Object.entries(status.kit.questions).map(([name, n]) => `${name} (${n.toLocaleString("en-US")})`).join(", ");
  return (
    <Panel title={TITLE} note={NOTE} actions={<Badge tone={tone} round>{word}</Badge>}>
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Gateway address" hint="The gateway that hands out the jobs. It must have benchmark jobs switched on.">
          <TextInput value={form.gateway_url} maxLength={200} disabled={fixed} placeholder="https://gateway.example:8443" onChange={(e) => patch({ gateway_url: e.target.value })} />
        </Field>
        <Field label="API key" hint="A key of that gateway, from its operator. Only the benchmark provider reads it, and it is never shown again.">
          <TextInput type="password" autoComplete="off" value={key} maxLength={128} disabled={fixed} placeholder={hasKey ? "Saved. Type another one to replace it." : "p2p-…"} onChange={(e) => setKey(e.target.value)} />
        </Field>
        <Field label="Free space to keep (GB)" hint="Jobs that would leave less free space than this on the drive are not taken.">
          <TextInput type="number" min={5} max={100000} value={String(form.floor_gb)} disabled={fixed} onChange={(e) => patch({ floor_gb: Math.trunc(Number(e.target.value)) })} />
        </Field>
        <Field label="Folder for models while a job runs" hint="Models are deleted after each job. Empty means a folder in the setup folder.">
          <TextInput value={form.work_dir} disabled={fixed} placeholder="In the setup folder" onChange={(e) => patch({ work_dir: e.target.value })} />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {status.state === "running"
          ? <Button variant="danger" disabled={busy} onClick={() => void run([ipc.benchStop], "The benchmark provider has stopped.")}>Stop</Button>
          : <Button variant="primary" disabled={fixed} onClick={() => void start()}>Start</Button>}
        {!hasKey && status.local_gateway !== "" && form.gateway_url === status.local_gateway && (
          <Button disabled={fixed} onClick={() => void run([() => ipc.benchMakeKey(dir)], "Your gateway made a key for the benchmark provider.")}>Make a key on my gateway</Button>
        )}
        {status.key_saved && (
          <Button disabled={fixed} onClick={() => void run([() => ipc.benchForgetKey(dir)], "The saved key is deleted here. The gateway still accepts it until it is deleted there too.")}>Forget the key</Button>
        )}
        <Button disabled={fixed} onClick={() => void pick()}>Choose a folder for models</Button>
      </div>
      <p className="m-0 text-[13px] text-muted">
        Tests in this app, with their number of questions: {tests}. {status.kit.test_build && "This is a test build of the benchmark programs."}
      </p>
      {status.signer && <p className="m-0 break-all text-[13px] text-muted">This computer signs its scores with the key {status.signer}.</p>}
      {status.log.length > 0 && (
        <pre aria-label="Benchmark provider log, newest first" className="m-0 max-h-[240px] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-well p-3 font-mono text-xs">{[...status.log].reverse().join("\n")}</pre>
      )}
    </Panel>
  );
}
