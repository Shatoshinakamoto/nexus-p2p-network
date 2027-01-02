/**
 * pages/Keys.tsx -- Gateway view: API keys for people (make, list with this month's use, delete), moved from the
 * first page without changing what it does (phase R1), and since R2 Edit limits (monthly cap and lowest node trust).
 *
 * Trust boundary: key names were typed by people and come back from the gateway admin API through Rust; they are
 * rendered as React text only (CWE-79). A new key is written by Rust to an owner-only file and never reaches this
 * page (CWE-522, CWE-532).
 * Security: only user keys offer Delete and Edit (the core refuses the root admin key as well); deleting cuts the
 * person off, so the operator confirms first (NIST AC-2). Widening a key to public nodes sends that person's prompts to
 * strangers' machines, so it asks first too (NIST AC-3). Monthly tokens accept digits only before Rust checks the range (CWE-20).
 * Dependencies: react 19.3.1, the app's ui components, model.ts and ipc.ts.
 */
import { Fragment, useState } from "react";
import * as ipc from "../ipc.ts";
import { capFromText, usageText } from "../model.ts";
import { useApp } from "../state.tsx";
import { Button, Field, Panel, Select, TextInput } from "../components/ui/index.tsx";
import { MONTHLY_TOKENS, suggestFileName } from "../easy.ts";
import { NumberInput, PathInput } from "../components/ui/pickers.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";
import { TrustOptions } from "./Nodes.tsx";

export function KeysPage() {
  const app = useApp();
  const ask = useConfirm();
  const dir = app.dir.trim();
  const [name, setName] = useState("");
  const [cap, setCap] = useState("");
  const [trust, setTrust] = useState("");
  const [path, setPath] = useState("");
  const [keys, setKeys] = useState<ipc.KeyRow[] | null>(null);
  /** The key being edited, with the form's text: cap ("" = default) and trust ("" = default). */
  const [editing, setEditing] = useState<{ id: string; cap: string; trust: string } | null>(null);

  const refresh = async (): Promise<boolean> => {
    const got = await ipc.listKeys(dir);
    if (!got.ok) { app.fail(got.error); return false; }
    setKeys(got.value);
    return true;
  };

  const make = async () => {
    const c = capFromText(cap);
    if (c === "bad") return app.fail("Monthly tokens must be a whole number from 0 up, or empty for the gateway's default.");
    const p = path.trim();
    const got = await ipc.createKey(dir, name.trim(), c, trust, p);
    if (!got.ok) return app.fail(got.error);
    await refresh();
    app.say(`Key made for ${got.value.name} and saved to ${p}.\n` +
      "Send that file privately (not in a public chat), then delete your copy. The window never shows the key.");
  };

  const remove = async (k: ipc.KeyRow) => {
    // SECURITY: deleting cuts the person off at once, so the operator confirms (NIST AC-2).
    if (!(await ask({
      title: `Delete the key for ${k.name}?`,
      body: "Their requests fail from now on. Their projects and files stay on the gateway.",
      yes: "Delete", danger: true,
    }))) return;
    const r = await ipc.deleteKey(dir, k.id);
    if (!r.ok) return app.fail(r.error);
    if (await refresh()) app.say(`The key for ${k.name} is deleted.`);
  };

  const saveLimits = async (k: ipc.KeyRow) => {
    if (!editing) return;
    const c = capFromText(editing.cap);
    if (c === "bad") return app.fail("Monthly tokens must be a whole number from 0 up, or empty for the gateway's default.");
    // SECURITY: widening to public nodes sends this person's prompts to strangers' machines (NIST AC-3).
    if (editing.trust === "public" && k.min_trust !== "public" && !(await ask({
      title: `Let ${k.name}'s prompts go to public nodes?`,
      body: "Public nodes are run by anyone who joined your gateway. Only do this for prompts that may be seen by strangers.",
      yes: "Allow public",
    }))) return;
    const r = await ipc.updateKey(dir, k.id, c, editing.trust);
    if (!r.ok) return app.fail(r.error);
    setEditing(null);
    if (await refresh()) app.say(`The limits of ${k.name}'s key are changed. The key itself stays the same.`);
  };

  return (
    <>
      <Panel title="Make a key" note="Each person who sends prompts to your gateway needs a key. A new key is saved to a file for you to send privately; the window never shows it. Delete cuts that person off at once.">
        <div className="grid grid-cols-[repeat(auto-fill,minmax(200px,1fr))] items-end gap-3">
          <Field label="Name" hint="Who the key is for, for example alice or alice@example.org: 1 to 64 letters, digits, spaces and . _ @ -">
            <TextInput maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Monthly tokens" hint="Most tokens (prompt plus answer) the key may use per calendar month. Empty uses the gateway's default.">
            <NumberInput min={0} step={100000} choices={MONTHLY_TOKENS} placeholder="default" value={cap} onChange={setCap} />
          </Field>
          <Field label="Nodes allowed" hint="The least trusted nodes this person's prompts may go to. private: your own machines; trusted: people you know; public: anyone. Empty uses the gateway's default.">
            <Select value={trust} onChange={(e) => setTrust(e.target.value)}><TrustOptions /></Select>
          </Field>
          <Field label="Save as" hint="Where to save the new key file, for example C:\Users\you\Documents\alice.key. It must not exist yet.">
            <PathInput kind="key" title="Save the new key as" save={suggestFileName(name, "key", "p2p-ai")} onProblem={app.fail} placeholder="full path of the new key file" value={path} onChange={setPath} />
          </Field>
        </div>
        <div className="flex gap-2">
          <Button variant="primary" onClick={() => void make()}>Make key</Button>
          <Button onClick={() => void refresh()}>Refresh</Button>
        </div>
      </Panel>

      {keys && (
        <Panel title="Keys">
          <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
            <table className="w-full min-w-[620px] border-collapse text-[13px]">
              <thead>
                <tr className="bg-well text-left text-xs font-semibold text-muted">
                  <th className="px-4 py-2.5">Name</th><th className="px-4 py-2.5">Role</th><th className="px-4 py-2.5">Used this month</th>
                  <th className="px-4 py-2.5">Nodes allowed</th><th className="px-4 py-2.5"><span className="sr-only">Action</span></th>
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <Fragment key={k.id}>
                  <tr className="border-t border-line">
                    <td className="px-4 py-2.5 font-medium" title={`key id ${k.id}`}>{k.name || "(no name)"}</td>
                    <td className="px-4 py-2.5 text-muted">{k.role}</td>
                    <td className="px-4 py-2.5">{usageText(k.total_tokens, k.requests, k.monthly_cap)}</td>
                    <td className="px-4 py-2.5 text-muted">{k.min_trust}</td>
                    <td className="px-4 py-2.5 text-right">
                      {/* SECURITY: only user keys are offered for editing and deletion; the root admin key stays. */}
                      {k.role === "user" && (
                        <div className="flex justify-end gap-2">
                          <Button onClick={() => setEditing(editing?.id === k.id ? null : { id: k.id, cap: k.monthly_cap === null ? "" : String(k.monthly_cap), trust: k.min_trust })}>Edit limits</Button>
                          <Button variant="danger" onClick={() => void remove(k)}>Delete</Button>
                        </div>
                      )}
                    </td>
                  </tr>
                  {editing?.id === k.id && (
                    <tr className="bg-well">
                      <td colSpan={5} className="px-4 py-3">
                        <div className="flex flex-wrap items-end gap-3">
                          <Field label="Monthly tokens" hint="Most tokens (prompt plus answer) per calendar month. Empty uses the gateway's default." className="w-[200px]">
                            <NumberInput min={0} step={100000} choices={MONTHLY_TOKENS} placeholder="default" value={editing.cap} onChange={(cap) => setEditing({ ...editing, cap })} />
                          </Field>
                          <Field label="Nodes allowed" hint="The least trusted nodes this person's prompts may go to. Empty uses the gateway's default." className="w-[220px]">
                            <Select value={editing.trust} onChange={(e) => setEditing({ ...editing, trust: e.target.value })}><TrustOptions /></Select>
                          </Field>
                          <Button variant="primary" onClick={() => void saveLimits(k)}>Save limits</Button>
                          <Button onClick={() => setEditing(null)}>Cancel</Button>
                        </div>
                      </td>
                    </tr>
                  )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </>
  );
}
