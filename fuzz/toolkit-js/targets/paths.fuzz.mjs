// Coverage-guided Jazzer.js target (PRC-B-13). DEV ONLY: never shipped; imports the toolkit read-only.
// Trust boundary: the bytes are attacker-controlled (a file or argument a model/user hands the toolkit).
// SECURITY: asserts the parser only throws ToolError (CWE-209), stays within time bounds (CWE-400) and, per
// target, its own safety property. Evidence for NIST SI-10, ASVS V5, CWE-20/22. No files, no network.
// Run: npm run fuzz:<name>   (see README.md). A crash input is saved as crash-* by libFuzzer.

import { checkRel, checkName } from "../../../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/paths.mjs";
import { guard } from "./common.mjs";
export function fuzz(data) {
  const s = data.toString("utf8");
  const segs = guard(() => checkRel(s, { allowRoot: data.length % 2 === 0 }));
  if (segs) for (const g of segs) {
    // SECURITY: no traversal or hidden separator survives checkRel (CWE-22).
    if (g === "" || g === "." || g === ".." || /[\\/:\0]/.test(g)) throw new Error("unsafe segment " + JSON.stringify(s));
  }
  guard(() => checkName(s));
}
