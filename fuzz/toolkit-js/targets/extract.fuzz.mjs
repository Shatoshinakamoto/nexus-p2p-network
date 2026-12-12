// Coverage-guided Jazzer.js target (PRC-B-13). DEV ONLY: never shipped; imports the toolkit read-only.
// Trust boundary: the bytes are attacker-controlled (a file or argument a model/user hands the toolkit).
// SECURITY: asserts the parser only throws ToolError (CWE-209), stays within time bounds (CWE-400) and, per
// target, its own safety property. Evidence for NIST SI-10, ASVS V5, CWE-20/22. No files, no network.
// Run: npm run fuzz:<name>   (see README.md). A crash input is saved as crash-* by libFuzzer.

import { detect, extractText } from "../../../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/extract.mjs";
import { guard } from "./common.mjs";
const NAMES = ["a.docx", "a.xlsx", "a.pptx", "a.odt", "a.pdf", "a.html", "a.txt", "a.json", "noext"];
export function fuzz(data) {
  if (data.length < 1) return;
  const name = NAMES[data[0] % NAMES.length];
  const buf = data.subarray(1);
  const ctx = { signal: new AbortController().signal };
  const det = guard(() => detect(buf.subarray(0, 4096), name, buf));
  if (det) guard(() => extractText(buf, det, ctx, 65536)); // docx/xlsx/pptx/odf (zip+xml), pdf, html, text
}
