// Coverage-guided Jazzer.js target (PRC-B-13). DEV ONLY: never shipped; imports the toolkit read-only.
// Trust boundary: the bytes are attacker-controlled (a file or argument a model/user hands the toolkit).
// SECURITY: asserts the parser only throws ToolError (CWE-209), stays within time bounds (CWE-400) and, per
// target, its own safety property. Evidence for NIST SI-10, ASVS V5, CWE-20/22. No files, no network.
// Run: npm run fuzz:<name>   (see README.md). A crash input is saved as crash-* by libFuzzer.

import { htmlText, decodeText } from "../../../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/extract.mjs";
import { guard } from "./common.mjs";
export function fuzz(data) {
  guard(() => htmlText(data.toString("latin1")));
  guard(() => htmlText(data.toString("utf8")));
  guard(() => decodeText(data, data.length % 2 ? "utf-8" : "utf-16le"));
}
