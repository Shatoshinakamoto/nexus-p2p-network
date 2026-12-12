# Coverage-guided fuzzing of the fs-workspace toolkit parsers (PRC-B-13)

Dev only. Never shipped, never imported by product code; the toolkit under `P2P-AI-Nodes/` is imported read-only.
Engine: Jazzer.js `@jazzer.js/core` 4.0.0 (libFuzzer, coverage-instrumented), pinned exact in `package.json` and
`package-lock.json`. `overrides.tar = 8.1.7` replaces the vulnerable `tar` 7.x pulled in by `cmake-js` (a
build-from-source helper that is unused with the prebuilt binary); `npm audit` reports 0 vulnerabilities (2026-12-12).

| Target | Parser(s) | Property checked |
|---|---|---|
| `targets/paths.fuzz.mjs` | `checkRel`, `checkName` | no `.`, `..`, empty or separator segment returned (CWE-22) |
| `targets/diff.fuzz.mjs` | `splitLines`, `editScript`, `unifiedHunks` | round-trip; script covers both inputs |
| `targets/glob.fuzz.mjs` | `compileGlob`, matcher | no ReDoS (CWE-1333) |
| `targets/extract.fuzz.mjs` | `detect`, `extractText` (zip/OOXML/ODF/PDF/HTML/text) | only `ToolError` escapes |
| `targets/html.fuzz.mjs` | `htmlText`, `decodeText` | only `ToolError` escapes |

All targets also fail on an input that takes over 2 s (CWE-400). Seeds are in `corpus/<name>/`; new finds go to the
git-ignored `.work/<name>/`.

```
cd fuzz/toolkit-js && npm ci
npm run paths        # or diff, glob, extract, html;  FUZZ_SECONDS=300 npm run extract  for longer
```

A crash is saved as `crash-*` in this folder; replay with `npx jazzer targets/<name>.fuzz.mjs crash-<hash>`.
Turn a real crash into a regression test in `P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/test/`.
