/**
 * keyboard-walk.mjs -- walks one screen with the Tab key alone (roadmap UIX-27), called by ui-smoke.mjs for every page.
 *
 * Purpose: report what can be clicked but not reached, a focus that does not show or is hidden, and a Tab trap
 * (WCAG 2.2: 2.1.1, 2.1.2, 2.4.7, 2.4.11). Same rules as claude-ui/tests/keyboard-walk.mjs in nexus-engine.
 * Inputs: a Playwright page. Outputs: {targets, stops, findings: [{where, rule, what}]}.
 * Trust boundary: test only; nothing here ships in the app.
 * Dependencies: none beyond the Playwright page given by the caller.
 */

/** More stops than any screen has; reaching it means that Tab goes round inside something. */
const MAX_STOPS = 600;

/** Runs in the page: marks what a mouse can use, and returns how many there are. */
function markTargets() {
  const seen = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && !el.closest("[inert],[aria-hidden=true],[hidden]") && el.checkVisibility({ opacityProperty: true });
  };
  // React keeps the handlers of an element in a property of the element, so a clickable <div> is found too.
  const handlers = (el) => el[Object.keys(el).find((k) => k.startsWith("__reactProps$")) ?? ""] ?? {};
  const native = "button,a[href],input,select,textarea,summary,[role=button],[role=tab],[role=switch],[role=checkbox],[role=radio],[role=link],[role=menuitem],[contenteditable=true]";
  for (const el of document.querySelectorAll("[data-kw]")) el.removeAttribute("data-kw");
  let n = 0;
  for (const el of document.querySelectorAll("body *")) {
    if (el.matches(":disabled,[aria-disabled=true]") || !seen(el)) continue;
    const usable = el.matches(native) || (handlers(el).onClick && !el.closest("label") && !el.querySelector(native) && !el.parentElement?.closest(native));
    if (usable) el.setAttribute("data-kw", String(n++));
  }
  return n;
}

/** Runs in the page: what has the focus now. */
function focused() {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const look = (e) => {
    const s = getComputedStyle(e);
    return [s.outlineStyle === "none" ? "" : `${s.outlineStyle}${s.outlineWidth}${s.outlineColor}`, s.boxShadow, s.borderColor, s.backgroundColor, s.textDecorationLine].join("|");
  };
  // The ring may be drawn on the box around the field, up to three levels up.
  const around = [el, el.parentElement, el.parentElement?.parentElement, el.nextElementSibling].filter(Boolean);
  const withFocus = around.map(look).join("#");
  const r = el.getBoundingClientRect();
  const inWindow = r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
  const spots = [[0.5, 0.5], [0.1, 0.5], [0.9, 0.5], [0.5, 0.1], [0.5, 0.9]].map(([x, y]) => document.elementFromPoint(r.left + r.width * x, r.top + r.height * y));
  const covered = !spots.some((t) => t && (el.contains(t) || t.contains(el) || t.closest("label")?.contains(el)));
  const scrollers = el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth;
  const name = (el.getAttribute("aria-label") || el.labels?.[0]?.textContent || el.textContent || el.getAttribute("placeholder") || "").trim().replace(/\s+/g, " ").slice(0, 60);
  window.__kwLast = { el, around, withFocus, look };
  // Something drawn again since the marks were set has none, but is what a person can use.
  const usable = el.matches("button,a[href],input,select,textarea,summary,[role]") || el.matches("pre");
  return { mark: el.getAttribute("data-kw"), usable, what: `${el.tagName.toLowerCase()}${el.getAttribute("role") ? `[${el.getAttribute("role")}]` : ""}${el.className && typeof el.className === "string" ? `.${el.className.split(" ")[0]}` : ""} “${name}”`, inWindow, covered, scrollers, small: r.width < 1 || r.height < 1 };
}

/** Runs in the page after the focus moved on: did the last thing look different while it had the focus? */
function lookedFocused() {
  const last = window.__kwLast;
  if (!last || !last.el.isConnected) return true;
  return last.around.map(last.look).join("#") !== last.withFocus;
}

/** Runs in the page: marked things that Tab did not reach, apart from the members of a group that arrow keys move in. */
function notReached(reached) {
  const got = new Set(reached);
  const groups = "[role=tablist],[role=radiogroup],[role=listbox],[role=menu],[role=menubar],[role=toolbar],[role=tree],[role=grid],[role=treegrid]";
  const list = [];
  for (const el of document.querySelectorAll("[data-kw]")) {
    if (got.has(el.getAttribute("data-kw"))) continue;
    const g = el.closest(groups);
    if (g && [...g.querySelectorAll("[data-kw]")].some((m) => got.has(m.getAttribute("data-kw")))) continue;
    // A hidden file field is opened by the button beside it.
    if (el.matches("input[type=file].sr-only")) continue;
    // The small buttons of a field (components/ui/pickers.tsx) repeat what the keyboard does in the field itself: arrow
    // keys open the choices, and a number can be typed instead of pressing Less or More.
    if (el.tabIndex < 0 && el.matches("button") && got.has(el.parentElement?.querySelector("input[role=combobox]")?.getAttribute("data-kw"))) continue;
    // Radio buttons of one name are one stop.
    if (el.matches("input[type=radio]") && [...document.getElementsByName(el.name)].some((m) => got.has(m.getAttribute("data-kw")))) continue;
    list.push(`${el.tagName.toLowerCase()}.${String(el.className).split(" ")[0]} “${(el.getAttribute("aria-label") || el.textContent || "").trim().replace(/\s+/g, " ").slice(0, 60)}”${el.tabIndex < 0 ? " (left out of the order)" : ""}`);
  }
  return list;
}

/** One screen: presses Tab from the top until the focus leaves the page. */
export async function walkScreen(page, where) {
  const total = await page.evaluate(markTargets);
  // Start before the first stop.
  await page.evaluate(() => {
    document.activeElement?.blur?.();
    window.getSelection()?.removeAllRanges();
    window.__kwLast = null;
    const start = document.createElement("span");
    start.tabIndex = -1;
    document.body.prepend(start);
    start.focus();
    start.remove();
  });
  const findings = [];
  const reached = [];
  const add = (rule, what) => findings.push({ where, rule, what });
  let stops = 0;
  let before = null;
  let ended = false;
  for (; stops < MAX_STOPS; stops++) {
    await page.keyboard.press("Tab");
    if (before && !(await page.evaluate(lookedFocused))) add("no visible focus (2.4.7)", before.what);
    const now = await page.evaluate(focused);
    if (now === null || (now.mark !== null && now.mark === reached[0])) {
      ended = true;
      break;
    }
    if (now.mark !== null) reached.push(now.mark);
    if (!now.small && (!now.inWindow || now.covered)) add("focus is hidden (2.4.11)", now.what);
    if (now.mark === null && !now.scrollers && !now.usable) add("stop without a use", now.what);
    before = now;
  }
  if (!ended) add("Tab goes round and round (2.1.2)", before?.what ?? "");
  for (const w of await page.evaluate(notReached, reached)) add("cannot be reached (2.1.1)", w);
  return { targets: total, stops, findings };
}
