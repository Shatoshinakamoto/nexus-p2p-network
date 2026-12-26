# Shared page package: the desktop pages in another program

Built 2026-12-26 (PRC-F-16a). Code: `P2P-AI-Desktop/app/src/host.ts`, `host-tauri.ts`, `pages-package.tsx`,
`vite.package.config.ts`.

## 1. Overview

The pages of the P2P-AI desktop app used to call Tauri directly, so no other program could show them. They now talk to a
small interface, the **host**. The desktop app gives them the Tauri host. Another program, for example NEXUS Desktop,
builds the page package and gives them its own.

## 2. How it works

```mermaid
flowchart LR
  P[Pages] --> I[ipc.ts: typed commands] --> H{host.ts}
  H --> T[host-tauri.ts: desktop app]
  H --> O[your host]
```

`npm run build:package` writes `dist-package/p2p-ai-pages.js` (about 780 KB, React and icons included) and
`p2p-ai-pages.css` (about 27 KB). The package exports `mountPages(element, host)`, which shows the pages and returns a
function that removes them. A host has one function, `call(command, args, onLine?)`. The command names and arguments are
those of `src/ipc.ts`; a command the host does not know should be rejected with a readable text.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A page asks for something it may not do | The **host decides**. It must check every command and argument against its own allow-list, as `src-tauri/src/main.rs` does | CWE-284, CWE-20, ASVS V5.1 |
| A later script puts itself between pages and host | The host is set once; a second one is refused | CWE-913 |
| The pages run without a host | Every command fails; there is no fallback | CWE-636 |
| Text from a node is shown as HTML | React text only | CWE-79 |
| Remote code | No remote files. Works under `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:` | ASVS V14.4 |

## 4. How to use it

```bash
cd P2P-AI-Desktop/app
npm ci && npm run build:package && npm run package-smoke
```

```html
<link rel="stylesheet" href="p2p-ai-pages.css">
<div id="pages"></div>
<script type="module">
  import { mountPages } from "./p2p-ai-pages.js";
  const allowed = new Set(["get_status"]);          // your own list
  mountPages(document.getElementById("pages"), {
    async call(command, args) {
      if (!allowed.has(command)) throw new Error("not available here");
      return window.myBackend.invoke(command, args); // your own channel, which checks args again
    },
  });
</script>
```

`myBackend` stands for your own program. Give the pages a window or an iframe of their own: their style sheet resets the
base styles of the document.

## 5. Dependencies

None new: React 19.3.1, Vite and TypeScript as pinned in `package.json`. `npm audit` on 2026-12-26: no known vulnerability.

## 6. Limitations

* The package is built from this repository and not published to npm.
* NEXUS Desktop still shows its own native pages; using the package there is a change in that repository.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `the page host is already set` | Mount once per document |
| `no page host is set` | Use `mountPages`; do not import single pages |

## 8. Test evidence

`tests/host.test.ts` and `tests/package-smoke.mjs` (all 23 pages in Chromium with a host that is not Tauri):
[run](../../HistoryTest/runs/2026-12-26_135338Z_desktop_bec0678/RUN.md). The app itself: 84 of 84 UI checks
([run](../../HistoryTest/runs/2026-12-26_135344Z_desktop-ui-smoke_bec0678/RUN.md)).
