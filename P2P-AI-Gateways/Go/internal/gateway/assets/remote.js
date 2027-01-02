// remote.js: the SHP-N9 phone page. It talks only to /remote/api/* on its own origin.
// SECURITY: everything the gateway sends (model names, tool names, arguments) is written with textContent, never as
// HTML (CWE-79). The session cookie is HttpOnly, so this script cannot read it; the CSRF token stays in memory.
"use strict";

let csrf = "1"; // before pairing the header only has to be present (a cross-site page cannot set it)
let shown = "";
const WAITING = "Waiting for the host to confirm.";

const $ = (id) => document.getElementById(id);

function say(text) { $("msg").textContent = text; }

async function api(path, body) {
  const opts = { credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers = { "Content-Type": "application/json", "X-P2P-Remote": csrf };
    opts.body = JSON.stringify(body);
  }
  const res = await fetch("/remote/api/" + path, opts);
  const data = await res.json().catch(() => ({}));
  if (data.csrf) csrf = data.csrf;
  return { status: res.status, data };
}

function step(name) {
  for (const id of ["claim", "confirm", "home"]) $(id).hidden = id !== name;
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

async function decide(run, a, decision) {
  const { status, data } = await api("decide", {
    run_id: run.id, approval_id: a.id, decision, arguments_sha256: a.arguments_sha256,
  });
  say(status === 200 ? "Recorded: " + data.state : (data.error && data.error.message) || "Failed");
  shown = "";
  await refresh();
}

function render(data) {
  $("scope").textContent = data.allow_publish
    ? "This device may approve every kind of call, including ones that can publish code."
    : "This device may approve file changes in the project only. Other calls can be rejected here.";
  const key = JSON.stringify(data.runs);
  if (key === shown) return; // keep scroll position while nothing changed
  shown = key;
  const box = $("runs");
  box.replaceChildren();
  if (!data.runs.length) box.append(el("p", "No agent runs."));
  for (const run of data.runs) {
    const card = el("div", undefined, "run");
    card.append(el("strong", run.model + " — " + run.state));
    card.append(el("div", run.id + " · step " + run.steps + "/" + run.max_steps + " · " + run.tool_calls + " tool calls"));
    const a = run.approval;
    if (a) {
      card.append(el("p", "Wants to call " + a.tool + " (" + a.access + ")" + (a.connector ? " via " + a.connector : "")));
      card.append(el("pre", JSON.stringify(a.arguments, null, 2)));
      if (a.may_approve) {
        const yes = el("button", "Approve");
        yes.type = "button";
        yes.addEventListener("click", () => decide(run, a, "approve"));
        card.append(yes);
      } else {
        card.append(el("p", "Approve this one on the host."));
      }
      const no = el("button", "Reject");
      no.type = "button";
      no.addEventListener("click", () => decide(run, a, "reject"));
      card.append(no);
    }
    box.append(card);
  }
}

async function refresh() {
  const { status, data } = await api("state");
  if (status === 401) { step("claim"); return; }
  if (status !== 200) { say((data.error && data.error.message) || "Cannot reach the gateway"); return; }
  if (data.paired) {
    if ($("msg").textContent === WAITING) say("");
    step("home");
    render(data);
    return;
  }
  step("confirm");
  $("check").textContent = data.check;
  $("confirmBtn").disabled = data.phone_confirmed;
  if (data.phone_confirmed) say(WAITING);
}

$("claimForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  csrf = "1";
  const { status, data } = await api("claim", { code: $("code").value, device_name: $("name").value });
  $("code").value = "";
  say(status === 200 ? "" : (data.error && data.error.message) || "Failed");
  if (status === 200) await refresh();
});

$("confirmBtn").addEventListener("click", async () => { await api("confirm", {}); await refresh(); });

for (const b of document.querySelectorAll(".forget")) {
  b.addEventListener("click", async () => {
    await api("forget", {});
    shown = "";
    say("Unpaired.");
    await refresh();
  });
}

async function loop() {
  try { await refresh(); } catch (e) { say("Cannot reach the gateway"); }
  setTimeout(loop, 3000);
}
loop();
