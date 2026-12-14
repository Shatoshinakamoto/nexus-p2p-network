// logjson.ts -- opt-in JSON structured logs for the TypeScript node (PRC-B-17).
//
// Purpose: with --log-json (or P2P_NODE_LOG_JSON=1) console.error/warn/info/debug write one JSON object per line on
// stderr: {"ts": RFC 3339 UTC, "level", "msg"}. Same flag/env name and fields as the Go node. Off by default.
// console.log is left alone: the CLI uses it for machine output (--version, --print-capabilities, --discover).
// Trust boundary: log text may embed peer-influenced strings.
// SECURITY: JSON.stringify escapes quotes, backslash and all control characters < 0x20; U+2028/2029 and DEL are
// escaped here too, so one call is always one line (CWE-117, NIST AU-3). Error objects are reduced to their
// message, never a stack (CWE-532). Dependencies: node:util only.
import { format } from "node:util";

/** True for --log-json or an env value of exactly "1" (allow-list; nothing else enables it). */
export function jsonLogsWanted(flagOn: boolean, env: NodeJS.ProcessEnv = process.env): boolean {
  return flagOn || env.P2P_NODE_LOG_JSON === "1";
}

/** Builds one JSON log line (no trailing newline). */
export function jsonLogLine(level: string, args: unknown[], now: Date = new Date()): string {
  // SECURITY: Errors become "Name: message" only; util.format would append the stack (CWE-532).
  const safe = args.map((a) => (a instanceof Error ? `${a.name}: ${a.message}` : a));
  const json = JSON.stringify({ ts: now.toISOString(), level, msg: format(...safe) });
  // SECURITY: JSON allows raw U+2028/2029 and DEL; escape them so line-splitting log shippers cannot be fooled.
  return json.replace(new RegExp("[\\u007f\\u2028\\u2029]", "g"), (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** Redirects console.error/warn/info/debug to JSON lines written with `write`. Returns a restore function. */
export function enableJsonLogs(write: (line: string) => void = (l) => { process.stderr.write(l + "\n"); }): () => void {
  const saved = { error: console.error, warn: console.warn, info: console.info, debug: console.debug };
  console.error = (...a: unknown[]) => write(jsonLogLine("error", a));
  console.warn = (...a: unknown[]) => write(jsonLogLine("warn", a));
  console.info = (...a: unknown[]) => write(jsonLogLine("info", a));
  console.debug = (...a: unknown[]) => write(jsonLogLine("debug", a));
  return () => { Object.assign(console, saved); };
}
