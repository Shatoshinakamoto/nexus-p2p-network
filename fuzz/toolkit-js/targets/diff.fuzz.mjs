// Coverage-guided Jazzer.js target (PRC-B-13). DEV ONLY: never shipped; imports the toolkit read-only.
// Trust boundary: the bytes are attacker-controlled (a file or argument a model/user hands the toolkit).
// SECURITY: asserts the parser only throws ToolError (CWE-209), stays within time bounds (CWE-400) and, per
// target, its own safety property. Evidence for NIST SI-10, ASVS V5, CWE-20/22. No files, no network.
// Run: npm run fuzz:<name>   (see README.md). A crash input is saved as crash-* by libFuzzer.

import { splitLines, editScript, unifiedHunks } from "../../../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/diff.mjs";
import { guard } from "./common.mjs";
export function fuzz(data) {
  const t = data.toString("utf8");
  const i = data.length ? data[0] % data.length : 0;
  const a = t.slice(0, i), b = t.slice(i);
  const { lines, finalNewline } = splitLines(a);
  if (lines.join("\n") + (a !== "" && finalNewline ? "\n" : "") !== a) throw new Error("splitLines does not round-trip");
  guard(() => unifiedHunks(a, b, { steps: 0, max: 200_000 }));
  const la = splitLines(a).lines, lb = splitLines(b).lines;
  const ops = guard(() => editScript(la, lb, { steps: 0, max: 200_000 }));
  if (ops) { // the script must rebuild b from a
    let ia = 0, ib = 0;
    for (const op of ops) { if (op === "=") { ia++; ib++; } else if (op === "-") ia++; else ib++; }
    if (ia !== la.length || ib !== lb.length) throw new Error("edit script does not cover both inputs");
  }
}
