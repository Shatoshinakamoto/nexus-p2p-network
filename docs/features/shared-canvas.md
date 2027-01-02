# Shared canvas

Rows DSV-32 and DSV-35 of the [plan](../roadmap/DECENTRALIZED-SERVICES-PLAN.md). A canvas is a [shared page](shared-pages.md) of another
kind: members, invite codes, sync, providers and their protection are the same and are explained there. This page has what is different.
Commands: [`p2phost page`](../commands/p2phost.md#shared-pages). Formats: [shared-page-formats.md](../files/shared-page-formats.md#canvases).

## 1. Overview

A white area without edges for boxes, ellipses, texts, notes, lines, arrows, pen lines and frames, with comments. Several people draw
on it, also offline. It becomes a picture (SVG), a web page or a public site.

## 2. How it works

- **Fields join one by one,** as in a [table](shared-tables.md#2-how-it-works): one person moves a box while another colours it, and
  both changes stay.
- The order of the shapes is what lies on top of what.
- A **frame** takes along what lies in it, and can be exported alone.
- **Undo** takes back your own steps since you opened the canvas, up to 100, as new changes. What others did stays.
- The app and the program break lines and choose colours by the same rule; both read one test file
  (`internal/shareddoc/testdata/canvas-text.json`), so the picture is what was on the screen. Letters may differ a little, because
  each computer uses its own system font.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A shape with script in it | The picture and the screen are built from checked numbers, words of closed lists and text; no script, no link, nothing to load | CWE-79, CWE-91 |
| Huge or broken shapes | Numbers up to six digits with two decimals, 2,000 points in a pen line, 5,000 characters in a shape, 10,000 parts | CWE-1284, CWE-770 |
| A comment in somebody else's name | **Not prevented:** the name is what the writer's app says. Every member who may write could write any name. The copy itself is signed by its member | accepted risk |

## 4. How to use it

In the desktop app, page **Shared pages**: choose *A canvas* under **Start something new**. Pick a tool and pull. With the keyboard:

| Key | What it does |
|---|---|
| V R O T N L A P F C | Select, box, ellipse, text, note, line, arrow, pen, frame, comment |
| Tab, Enter, Shift+Enter | Go to the next shape, select it, select one more |
| Arrow keys, with Shift | Move by 1 or 10 |
| Delete, Ctrl+D, Ctrl+Z | Delete, copy, undo |
| Wheel, Ctrl and wheel, Alt and pull | Move the canvas, zoom, move by pulling |

```bash
p2phost page new --kind canvas --title Plan --as Ann
echo '[{"do":"add","is":"shape","fields":{"kind":"rect","x":"0","y":"0","w":"160","h":"90","text":"Start"}}]' | p2phost page edit --page ID
p2phost page export --page ID --out plan.svg            # --part FRAME_ID for one frame
p2phost page publish --page ID --site plan              # public, then p2phost push
```

## 5. Dependencies

No new one: Go standard library; the desktop app draws with React's own SVG elements.

## 6. Limitations and known risks

- One text is drawn with at most 200 lines; `…` stands for the rest. The text itself stays whole.
- No PDF file. **Save as PNG picture** is in the desktop app only (`p2phost` writes SVG). The webview draws the
  shapes itself (`canvasPng.ts`), at twice their size and at most 8192 pixels on a side or 16 million in all; nothing is
  loaded from a URL, so the security policy is unchanged (CWE-79, CWE-400). The app writes a new file only (CWE-73).
- No pictures on the canvas yet, no arrows that hold on to a shape, no turning, no cursors of the others.
- Comments are part of the canvas for all members. They are not in the picture or the site.
- Every change saves the whole document. How fast a drawing with thousands of parts is was not measured.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| An empty area although others drew | Press **Show all** |
| A shape jumps back | The change was refused or not saved; the message says why |
| The picture has other letters | The font of that computer is another one |

## 8. Test evidence

`internal/shareddoc/record_test.go` (joining, hostile shapes, the picture is read by an XML reader and has only known elements),
`internal/peerhost/tables_test.go`, desktop `shared-canvas.test.ts` and `ui-smoke.mjs` (mouse, keyboard, undo).

Runs: all node packages with the race detector ([run](../../HistoryTest/runs/2026-12-26_175702Z_node-go_352eaea/RUN.md)); desktop [with the real program](../../HistoryTest/runs/2026-12-26_175952Z_desktop_352eaea/RUN.md),
[core](../../HistoryTest/runs/2026-12-26_180000Z_desktop_352eaea/RUN.md), [interface logic](../../HistoryTest/runs/2026-12-26_180007Z_desktop_352eaea/RUN.md) and [interface in a browser](../../HistoryTest/runs/2026-12-26_180009Z_desktop_352eaea/RUN.md); Windows builds under [Wine](../../HistoryTest/runs/2026-12-26_180240Z_node-go_352eaea/RUN.md), where
two tests fail that fail only under Wine. After the repairs of 2026-12-26: [node programs](../../HistoryTest/runs/2026-12-26_182748Z_node-go_b6c7939/RUN.md).
