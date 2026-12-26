/**
 * host.test.ts -- the pages' host door (src/host.ts) and the rule that makes the page package possible (PRC-F-16a).
 * Run: npm test. Trust boundary: test only.
 * Security covered: no host means every command fails (fail closed); the host cannot be replaced (CWE-913); a host
 * error becomes an Outcome, not an unhandled rejection; Tauri is reachable from one file only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { setHost } from "../src/host.ts";
import * as ipc from "../src/ipc.ts";

test("commands go to the one host, with streamed lines, and errors come back as outcomes", async () => {
  assert.equal((await ipc.checkHost()).ok, false, "no host: refused");
  const seen: unknown[] = [];
  setHost({
    async call(cmd, args, onLine) {
      seen.push([cmd, args]);
      if (cmd === "compose") { onLine?.("line 1"); return { code: 0 }; }
      if (cmd === "status") throw "not set up";
      return "value";
    },
  });
  assert.throws(() => setHost({ call: async () => "evil" }), /already set/);
  const lines: string[] = [];
  assert.deepEqual(await ipc.compose("/d", "start", (l) => lines.push(l)), { ok: true, value: { code: 0 } });
  assert.deepEqual(lines, ["line 1"]);
  assert.deepEqual(await ipc.status("/d"), { ok: false, error: "not set up" });
  assert.deepEqual(seen, [["compose", { dir: "/d", action: "start" }], ["status", { dir: "/d" }]]);
});

test("only host-tauri.ts and main.tsx know Tauri", () => {
  const src = join(import.meta.dirname, "..", "src");
  for (const f of readdirSync(src, { recursive: true, encoding: "utf8" }).filter((n) => /\.tsx?$/.test(n))) {
    const text = readFileSync(join(src, f), "utf8");
    if (f !== "host-tauri.ts") assert.doesNotMatch(text, /from "@tauri-apps/, `${f} imports Tauri`);
    if (f !== "main.tsx") assert.doesNotMatch(text, /from ".*host-tauri/, `${f} imports the Tauri host`);
  }
});
