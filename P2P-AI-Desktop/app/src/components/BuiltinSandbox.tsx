/**
 * components/BuiltinSandbox.tsx -- "Built-in sandbox (no Docker)" on the Setup page (ADR-057 NB4,
 * docs/features/native-sandbox.md section 4).
 *
 * Purpose: on a computer without Docker or Podman (the Auto rule: Docker when it is installed and fits, else the
 * built-in sandbox), the app runs the Go node and the sandbox runner as programs; job steps run in the operating
 * system's own sandbox (Linux Landlock + seccomp, Windows 11 MXC ProcessContainer) with no VM. This panel joins a
 * gateway with a join file, then starts or stops the two programs. Node mode only.
 * Trust boundary: the panel sends the join file's path and the typed settings; Rust reads the file itself and checks
 * every value (builtin.rs, join.rs), so nothing here becomes a path the node trusts (CWE-20, CWE-73). Everything shown
 * is React text, never HTML (CWE-79).
 * Toolchains (NB5): "Install toolchains" downloads the pinned packs through p2psandbox, which checks their SHA-256.
 * Security: the token never passes through the webview; the runner refuses to start when its sandbox check fails,
 * and the panel then says so instead of running anything unconfined (fail closed).
 * Dependencies: react, the app's ui components, ipc.ts.
 */
import { useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { appendModelName, formatLocalModelOption, removeModelName } from "../builtinModels.ts";
import { Badge, Button, Panel } from "./ui/index.tsx";

const BACKEND_TEXT: Record<string, string> = {
  "linux-native": "Linux sandbox (Landlock and seccomp)",
  "windows-mxc": "Windows ProcessContainer (Windows 11)",
};

export function BuiltinSandbox({ dir }: { dir: string }) {
  const [st, setSt] = useState<ipc.BuiltinStatus | null>(null);
  const [note, setNote] = useState("");
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [models, setModels] = useState("");
  const [detectedModels, setDetectedModels] = useState<ipc.LocalModel[]>([]);
  const [role, setRole] = useState<"both" | "tools">("both");
  const [ollama, setOllama] = useState("http://127.0.0.1:11434");
  // Web tools (ADR-057 NB7). Only Linux has the brokered runner so far; elsewhere the choice is fixed to "off".
  const [web, setWeb] = useState<"brokered" | "off" | "unsandboxed">("brokered");
  const load = async () => {
    const r = await ipc.builtinStatus(dir);
    if (r.ok) setSt(r.value);
    else setNote(r.error);
    // UIX-05 / CCR-3: best-effort local Ollama discovery to populate the picker without blocking setup.
    const lm = await ipc.localNode(dir);
    if (lm.ok) setDetectedModels(lm.value.models ?? []);
  };
  useEffect(() => { void load(); }, [dir]);
  const join = async () => {
    setNote("Checking the join file...");
    const list = models.split(",").map((m) => m.trim()).filter((m) => m !== "");
    const r = await ipc.builtinJoin(dir, { path: path.trim(), name: name.trim(), models: list, role, ollama_url: ollama.trim(), web: st?.backend === "linux-native" ? web : "off" });
    setNote(r.ok ? "Joined. Start the built-in sandbox to take work; you can delete the join file you received." : r.error);
    void load();
  };
  const run = async (start: boolean) => {
    setNote(start ? "Starting: the runner checks its sandbox first (up to a minute)..." : "Stopping...");
    const r = start ? await ipc.builtinStart(dir) : await ipc.builtinStop();
    setNote(r.ok ? (start ? "Running. The node joins the gateway and takes jobs." : "Stopped.") : r.error);
    void load();
  };
  const installPacks = async () => {
    setNote("Downloading the toolchains (Node.js; Python on Windows) and checking their SHA-256...");
    const r = await ipc.builtinInstallPacks(dir);
    setNote(r.ok ? `Installed: ${r.value.join("; ")}. Jobs can run them after the next Start.` : r.error);
    void load();
  };
  if (!st) return null;
  const field = "rounded-md border border-line bg-well px-2 py-1 text-[13px]";
  return (
    <Panel title="Built-in sandbox (no Docker)" note="Runs this computer's node and its job sandbox as programs, with no Docker, Podman or virtual machine. Jobs can write only their own folder, cannot read your files and have no network. Node mode only.">
      {!st.backend && <p className="m-0 text-[13px]">The built-in sandbox is not available on this system yet (Linux and Windows 11 first). Use Docker.</p>}
      {st.backend && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0 text-[13px]">
          <li className="flex items-center gap-2">Sandbox <Badge tone="ok">{BACKEND_TEXT[st.backend] ?? st.backend}</Badge></li>
          <li className="flex items-center gap-2">
            Programs in native-bin
            {st.programs_found ? <Badge tone="ok">Found</Badge> : <Badge tone="warn">Missing</Badge>}
            {!st.programs_found && <span className="text-muted">Put p2pnode, p2psandbox and p2p-nativebox in the setup folder's native-bin.</span>}
          </li>
          <li className="flex items-center gap-2">
            Toolchains for jobs
            {st.packs ? <Badge tone="ok">Installed</Badge> : <Badge tone="warn">Not installed</Badge>}
            {!st.packs && <span className="text-muted">Optional: Node.js (and Python on Windows), pinned and checked, without using your own installed programs.</span>}
          </li>
          <li className="flex items-center gap-2">Gateway {st.prepared ? <Badge tone="ok">Joined</Badge> : <Badge tone="warn">Not joined</Badge>}</li>
          <li className="flex items-center gap-2">Node and runner {st.running ? <Badge tone="ok">Running</Badge> : <Badge tone="warn">Stopped</Badge>}</li>
        </ul>
      )}
      {st.backend && (
        <div className="grid grid-cols-[auto_1fr] items-center gap-2 text-[13px]">
          <label htmlFor="nb-join">Join file</label>
          <input id="nb-join" className={field} value={path} placeholder="full path of the join file" onChange={(e) => setPath(e.target.value)} />
          <label htmlFor="nb-name">Node name</label>
          <input id="nb-name" className={field} value={name} placeholder="letters, digits, . _ -" onChange={(e) => setName(e.target.value)} />
          <label htmlFor="nb-role">Work</label>
          <select id="nb-role" className={field} value={role} onChange={(e) => setRole(e.target.value === "tools" ? "tools" : "both")}>
            <option value="both">Models and tools</option>
            <option value="tools">Tools only (no Ollama)</option>
          </select>
          <label htmlFor="nb-models">Models</label>
          <div className="flex flex-col gap-1.5">
            {detectedModels.length > 0 && (
              <select
                aria-label="Add detected Ollama model"
                className={field}
                disabled={role === "tools"}
                value=""
                onChange={(e) => {
                  if (e.target.value) setModels((cur) => appendModelName(cur, e.target.value));
                }}
              >
                <option value="">Add detected Ollama model...</option>
                {detectedModels.map((m) => (
                  <option key={m.name} value={m.name}>{formatLocalModelOption(m)}</option>
                ))}
              </select>
            )}
            <input id="nb-models" className={field} value={models} disabled={role === "tools"} placeholder="qwen2.5:0.5b, llama3.2:1b" onChange={(e) => setModels(e.target.value)} />
            {role !== "tools" && models.split(",").map((s) => s.trim()).filter(Boolean).length > 0 && (
              <div className="flex flex-wrap gap-1">
                {models.split(",").map((s) => s.trim()).filter(Boolean).map((m) => (
                  <button
                    key={m}
                    type="button"
                    aria-label={`Remove model ${m}`}
                    className="rounded border border-line bg-well px-1.5 py-0.5 text-xs hover:opacity-80"
                    onClick={() => setModels((cur) => removeModelName(cur, m))}
                  >
                    {m} ×
                  </button>
                ))}
              </div>
            )}
          </div>
          <label htmlFor="nb-ollama">Ollama</label>
          <input id="nb-ollama" className={field} value={ollama} disabled={role === "tools"} onChange={(e) => setOllama(e.target.value)} />
          <label htmlFor="nb-web">Web tools</label>
          <select
            id="nb-web"
            className={field}
            value={st.backend === "linux-native" ? web : "off"}
            disabled={st.backend !== "linux-native"}
            title={st.backend === "linux-native" ? "Lets jobs fetch web pages through a filtered proxy" : "Web tools on this system are not available yet"}
            onChange={(e) => setWeb(e.target.value === "off" ? "off" : e.target.value === "unsandboxed" ? "unsandboxed" : "brokered")}
          >
            <option value="brokered">Sandboxed (recommended)</option>
            <option value="off">Off</option>
            <option value="unsandboxed">Without sandbox (not safe)</option>
          </select>
          {st.backend === "linux-native" && web === "unsandboxed" && (
            // SECURITY: the INSECURE choice is spelled out next to the control (CISA Secure by Design, no silent opt-in).
            <p className="col-span-2 text-sm text-red-600" role="alert">
              Not safe: the web runner then runs as you, with your files and your network. Use it only on a machine
              with nothing private on it. The gateway must also allow it (GATEWAY_NET_ACCEPT_UNCONFINED).
            </p>
          )}
        </div>
      )}
      {st.backend && (
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => void join()} disabled={st.running || path.trim() === "" || name.trim() === ""}>Join gateway</Button>
          {st.running
            ? <Button onClick={() => void run(false)}>Stop</Button>
            : <Button variant="primary" onClick={() => void run(true)} disabled={!st.programs_found || !st.prepared}>Start</Button>}
          <Button onClick={() => void installPacks()} disabled={st.running || !st.programs_found}>{st.packs ? "Update toolchains" : "Install toolchains"}</Button>
          <Button onClick={() => void load()}>Check again</Button>
        </div>
      )}
      {note && <p className="m-0 text-[13px]" aria-live="polite">{note}</p>}
    </Panel>
  );
}
