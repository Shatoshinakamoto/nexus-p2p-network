#!/usr/bin/env node
// CLI: p2pnode --config node.json [--once] [--print-capabilities] [--version]
import { VERSION, ConfigError, load, Config } from "./config.js";
import { KeyFileError } from "./keyfile.js";
import { Node } from "./node.js";
import { discover, resolveAuto, reselectAuto } from "./discovery.js";
import { enableJsonLogs, jsonLogsWanted } from "./logjson.js";
import { setJobJson } from "./joblog.js";

async function main(): Promise<number> {
  const a = process.argv.slice(2);
  if (a.includes("--version")) { console.log("p2pnode-typescript " + VERSION); return 0; }
  const known = ["--config", "--once", "--print-capabilities", "--version", "--discover", "--log-json"];
  const ci = a.indexOf("--config");
  if (a.some((x, i) => x.startsWith("--") && !known.includes(x)) || (ci >= 0 && !a[ci + 1])) { console.error("usage: p2pnode --config <file> [--once] [--print-capabilities]"); return 2; }
  if (jsonLogsWanted(a.includes("--log-json"))) {
    enableJsonLogs(); // SECURITY: JSON mode escapes control chars (CWE-117)
    setJobJson(true); // PRC-H-02: structured job log fields alongside the JSON logs
  }
  let cfg: Config;
  try { cfg = load(ci >= 0 ? a[ci + 1] : undefined); }
  catch (e) { console.error("config error:", e instanceof ConfigError ? e.message : e); return 2; }
  if (a.includes("--discover")) {
    // Suggest mode only: list, never connect (docs/features/node-discovery.md).
    if (cfg.discovery !== "suggest" && cfg.discovery !== "auto") { console.error('discovery is off: set "discovery": "suggest" and "discovery_directories" in the config'); return 2; }
    console.log(JSON.stringify(await discover(cfg), null, 1));
    return 0;
  }
  const base = cfg; // the config as written (no gateway yet): every re-selection starts from it
  let current = "";
  const pickGateway = async (): Promise<void> => {
    // Retry with backoff (5 s doubling to 5 min) until a verified open gateway qualifies.
    for (let wait = 5000; ; wait = Math.min(wait * 2, 300000)) {
      try { const res = await resolveAuto(base); cfg = res.cfg; current = res.pick.gateway_id; console.log(`discovery auto: gateway ${current} (${res.pick.median_ms} ms)`); return; }
      catch (e) { console.error(`discovery auto: ${(e as Error).message}; retrying in ${wait / 1000} s`); await new Promise((r) => setTimeout(r, wait)); }
    }
  };
  if (cfg.discovery === "auto") await pickGateway();
  let ending = false; let node!: Node;
  // NODE-SPEC 11: SIGINT and SIGTERM start a graceful shutdown. On Windows Node delivers Ctrl+Break as SIGBREAK and
  // closing the console window as SIGHUP (SIGHUP is left alone elsewhere, so `nohup` keeps working).
  const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", ...(process.platform === "win32" ? (["SIGBREAK", "SIGHUP"] as NodeJS.Signals[]) : [])];
  for (const s of signals) process.on(s, () => { ending = true; node?.shutdown(); });
  for (;;) {
    // An unsafe or malformed identity key file stops the node like a bad config (exit 2, as in the other nodes).
    try { node = new Node(cfg); }
    catch (e) { if (e instanceof KeyFileError) { console.error("config error:", e.message); return 2; } throw e; }
    if (a.includes("--print-capabilities")) { console.log(JSON.stringify(await node.capabilities(), null, 1)); return 0; }
    let switched = false; let watcher: NodeJS.Timeout | undefined;
    if (base.discovery === "auto" && !a.includes("--once")) {
      const cur = current, n = node;
      // Every 15 minutes: a clearly better open gateway (or the loss of the current one) stops this node cleanly (running jobs
      // are answered unavailable, as on any shutdown) so the loop joins the better one. A failed discovery never switches.
      watcher = setInterval(() => { void reselectAuto(base, cur).then((r) => {
        if (r.changed && !ending && !switched) { switched = true; console.log(`discovery auto: switching to gateway ${r.pick.gateway_id} (${r.pick.median_ms} ms)`); n.shutdown(); }
      }).catch(() => { /* keep the current gateway */ }); }, RESELECT_EVERY_MS);
      watcher.unref();
    }
    const code = await node.run(a.includes("--once"));
    if (watcher) clearInterval(watcher);
    if (!switched || ending || !node.drained) return code; // an undrained node exits; a supervisor restarts it
    await pickGateway();
  }
}
const RESELECT_EVERY_MS = 15 * 60 * 1000;
// process.exit after run(): jobs abandoned after the grace period must not keep the process alive (NODE-SPEC 11).
main().then((c) => process.exit(c));
