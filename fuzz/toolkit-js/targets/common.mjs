// Coverage-guided Jazzer.js target (PRC-B-13). DEV ONLY: never shipped; imports the toolkit read-only.
// Trust boundary: the bytes are attacker-controlled (a file or argument a model/user hands the toolkit).
// SECURITY: asserts the parser only throws ToolError (CWE-209), stays within time bounds (CWE-400) and, per
// target, its own safety property. Evidence for NIST SI-10, ASVS V5, CWE-20/22. No files, no network.
// Run: npm run fuzz:<name>   (see README.md). A crash input is saved as crash-* by libFuzzer.

import { ToolError } from "../../../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/paths.mjs";
/** guard runs fn; a ToolError is the parser rejecting input (fine), anything else is a finding. */
export function guard(fn) {
  const t0 = Date.now();
  try { return fn(); } catch (e) {
    if (e instanceof ToolError) return undefined;
    throw e; // SECURITY: unexpected exception type = bug (CWE-209/CWE-248)
  } finally {
    // SECURITY: one input must not take long (CWE-400).
    if (Date.now() - t0 > 2000) throw new Error("input took over 2 s");
  }
}
