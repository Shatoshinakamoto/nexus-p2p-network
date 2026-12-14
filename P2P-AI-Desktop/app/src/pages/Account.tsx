/**
 * pages/Account.tsx -- "Sign in with a P2P-AI account" (ADR-030 phase A3, desktop; docs/features/desktop-account-sign-in.md).
 *
 * Purpose: the person signs in at their account service in the system browser, then sees their profile, where the
 * account is signed in (with End), can pick their own password, and, where this computer runs a gateway, can fill in
 * Setup's "Account sign-in" option for that account service and check that the gateway accepts the account.
 * "Sign this gateway in" (NR-18, OperatorPanel below) signs the person in once more with scope operate, for the
 * gateway's public adverts; that sign-in is handed to the gateway by Rust and never kept by this app.
 * "Contribute this computer" (ContributorPanel below, opt-in: nothing happens until a button is pressed) binds this
 * computer's built-in node to the account at its gateway, shows the account's bound nodes and score, or unbinds it.
 * Trust boundary: everything shown (name, e-mail, devices) comes from the account service through Rust and is
 * rendered as React text only (CWE-79). The home address and passwords typed here are checked in Rust and by the home.
 * Security: no token ever reaches this page (the refresh token stays in Rust and the OS keychain, CWE-522); password
 * fields use autocomplete hints and are cleared after each try (CWE-316 in the view's memory is kept short); ending a
 * session and signing out ask first (NIST AC-2); the fallback link is the URL Rust built from the checked address.
 * Dependencies: react 19.3.1, the app's ui components and ipc.ts.
 */
import { useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import type { PageId } from "../view.ts";
import { Badge, Button, Field, Panel, TextInput } from "../components/ui/index.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";

/** "Name of the app" for the account service's built-in client ids; anything else is shown as sent. */
const CLIENTS: Record<string, string> = {
  "p2p-desktop": "P2P-AI desktop app", "p2p-ai-ide": "P2P-AI IDE", tandemforge: "TandemForge", "p2pai-cli": "p2pai command line",
};
const when = (s: number) => (s > 0 ? new Date(s * 1000).toLocaleString() : "never");

export function AccountPage({ go }: { go: (p: PageId) => void }) {
  const app = useApp();
  const ask = useConfirm();
  const dir = app.dir.trim();
  const [view, setView] = useState<ipc.AccountView | null>(null);
  const [home, setHome] = useState("");
  const [waiting, setWaiting] = useState<{ url: string; opened: boolean } | null>(null);
  const [sessions, setSessions] = useState<ipc.AccountSession[] | null>(null);
  const [pw, setPw] = useState({ current: "", next: "", again: "" });
  const [check, setCheck] = useState<ipc.GatewayCheck | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    const got = await ipc.accountStatus(dir);
    if (!got.ok) return app.fail(got.error);
    setView(got.value);
    if (!got.value.signed_in) setHome((h) => h || got.value.suggested_home);
    if (got.value.warning) app.fail(got.value.warning);
  };
  // Reload when the setup folder changes (the suggested home comes from its .env).
  useEffect(() => { void load(); }, [dir]);

  const signIn = async () => {
    const b = await ipc.accountBegin(home.trim());
    if (!b.ok) return app.fail(b.error);
    setWaiting(b.value);
    const got = await ipc.accountWait(dir);
    setWaiting(null);
    if (!got.ok) return app.fail(got.error);
    setView(got.value);
    setSessions(null);
    setCheck(null);
    app.say(got.value.must_change
      ? "Signed in. The operator gave you a one-time password: pick your own below before you use the account elsewhere."
      : `Signed in as ${got.value.profile?.email ?? "your account"}.`);
  };

  const signOut = async () => {
    if (!(await ask({ title: "Sign out of your P2P-AI account?", body: "This app forgets the sign-in and ends this session at the account service. Your other devices stay signed in.", yes: "Sign out" }))) return;
    const r = await ipc.accountSignOut();
    if (!r.ok) return app.fail(r.error);
    setSessions(null);
    setCheck(null);
    await load();
    app.say("Signed out.");
  };

  const loadSessions = async () => {
    const got = await ipc.accountSessions();
    if (!got.ok) { await load(); return app.fail(got.error); }
    setSessions(got.value);
  };

  const end = async (s: ipc.AccountSession) => {
    // SECURITY: ending a session signs that device out at once (NIST AC-2), so ask first.
    if (!(await ask({
      title: s.current ? "End this app's own session?" : `End the session of ${CLIENTS[s.client] ?? s.client}?`,
      body: s.current ? "This app is signed out." : "That device has to sign in again.",
      yes: "End session", danger: true,
    }))) return;
    const r = await ipc.accountEndSession(s.id);
    if (!r.ok) return app.fail(r.error);
    if (s.current) { await load(); setSessions(null); return app.say("This app's session is ended; you are signed out."); }
    await loadSessions();
    app.say("That session is ended.");
  };

  const changePw = async () => {
    if (pw.next !== pw.again) return app.fail("The two new passwords are not the same.");
    setBusy(true);
    const r = await ipc.accountChangePassword(pw.current, pw.next);
    setBusy(false);
    // SECURITY: the passwords leave the page's state after each try.
    setPw({ current: "", next: "", again: "" });
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say("Password changed. Your other devices were signed out and sign in again with the new one.");
  };

  const useForGateway = async () => {
    const got = await ipc.accountGatewayValue();
    if (!got.ok) return app.fail(got.error);
    app.setValue("accounts-homes", got.value);
    app.say(`Setup's "Account sign-in" option now names ${view?.host ?? "your account service"}. Open Setup and run Set up, then Start, so your gateway accepts accounts from it. Your gateway also needs its own gateway id (not volunteer-gw).`);
  };

  const checkGateway = async () => {
    setCheck(null);
    const got = await ipc.accountCheckGateway(dir);
    if (!got.ok) return app.fail(got.error);
    setCheck(got.value);
  };

  if (!view) return <Panel title="Account"><p className="text-sm">Reading the sign-in...</p></Panel>;

  if (!view.signed_in) {
    return (
      <div className="space-y-4">
      <Panel title="Sign in with a P2P-AI account" note="One account for the website, the IDE, TandemForge and this app. Your password is typed only at your account service, in your browser.">
        {waiting ? (
          <div className="space-y-3 text-sm">
            <p>{waiting.opened ? "Your browser opened your account service's sign-in page. Finish there; this page waits up to 5 minutes." : "Open this address in your browser and sign in there; this page waits up to 5 minutes:"}</p>
            <p className="break-all font-mono text-xs select-all">{waiting.url}</p>
            <Button onClick={() => void ipc.accountCancel()}>Cancel</Button>
          </div>
        ) : (
          <div className="space-y-3">
            <Field label="Account service" hint="The https address of your account service, for example https://accounts.example.org. For a test on this computer only: http://127.0.0.1:<port>.">
              <TextInput value={home} onChange={(e) => setHome(e.target.value)} placeholder="https://accounts.example.org" spellCheck={false} />
            </Field>
            <Button variant="primary" disabled={!home.trim()} onClick={() => void signIn()}>Sign in</Button>
          </div>
        )}
      </Panel>
      {app.role !== "node" && <OperatorPanel dir={dir} go={go} />}
      </div>
    );
  }

  const p = view.profile;
  return (
    <div className="space-y-4">
      <Panel title="Your account" actions={<Button onClick={() => void signOut()}>Sign out</Button>}>
        <dl className="grid grid-cols-[10rem_1fr] gap-y-1 text-sm">
          <dt>Account service</dt><dd>{view.host}</dd>
          {p && <><dt>Name</dt><dd>{p.name || "(none)"}</dd></>}
          {p && <><dt>E-mail</dt><dd>{p.email}</dd></>}
          {p && <><dt>Account id</dt><dd className="font-mono text-xs break-all">{p.id}</dd></>}
          {p && <><dt>Two-step sign-in</dt><dd>{p.totp ? <Badge tone="ok">authenticator on</Badge> : <Badge>off</Badge>} {p.passkeys > 0 && <Badge tone="ok">{`${p.passkeys} passkey${p.passkeys === 1 ? "" : "s"}`}</Badge>}</dd></>}
        </dl>
      </Panel>

      <Panel title={view.must_change ? "Pick your own password" : "Password"}
        note={view.must_change ? "The operator gave you a one-time password. Until you pick your own, the account service gives no tokens for gateways." : "Changing it signs your other devices out."}>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label={view.must_change ? "One-time password" : "Current password"}>
            <TextInput type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} />
          </Field>
          <Field label="New password" hint="8 or more characters; a passphrase of a few words works well. Common passwords are refused.">
            <TextInput type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} />
          </Field>
          <Field label="New password again">
            <TextInput type="password" autoComplete="new-password" value={pw.again} onChange={(e) => setPw({ ...pw, again: e.target.value })} />
          </Field>
        </div>
        <Button className="mt-3 self-start" variant={view.must_change ? "primary" : "default"} disabled={busy || !pw.current || !pw.next} onClick={() => void changePw()}>Change password</Button>
      </Panel>

      <Panel title="Where you are signed in" actions={<Button onClick={() => void loadSessions()}>{sessions ? "Refresh" : "Show"}</Button>}>
        {sessions && (sessions.length === 0 ? <p className="text-sm">No sessions.</p> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left"><th>App</th><th>Device</th><th>Signed in</th><th>Last used</th><th /></tr></thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td>{CLIENTS[s.client] ?? s.client} {s.current && <Badge tone="ok">this app</Badge>}</td>
                  <td>{s.device || "-"}</td>
                  <td>{when(s.created)}</td>
                  <td>{when(s.last_used)}</td>
                  <td className="text-right"><Button variant="danger" onClick={() => void end(s)}>End</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Panel>

      {app.role !== "node" && (
        <Panel title="Your gateway and this account service"
          note="Let people with an account at this account service use your gateway with their own account, metered on their own key.">
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void useForGateway()}>Use for my gateway</Button>
            <Button onClick={() => go("setup")}>Open Setup</Button>
            <Button disabled={!dir} onClick={() => void checkGateway()}>Check my gateway</Button>
          </div>
          {check && (
            <p className="mt-3 text-sm">
              {check.accepted ? <Badge tone="ok">accepted</Badge> : <Badge tone="warn">not yet</Badge>} {check.message}
              {check.status > 0 && ` (gateway ${check.gateway_id}, status ${check.status})`}
            </p>
          )}
        </Panel>
      )}
      {app.role !== "node" && <OperatorPanel dir={dir} go={go} />}
      <ContributorPanel dir={dir} home={view.home} go={go} />
    </div>
  );
}

/**
 * Contributor screen: bind this computer's node (built-in engine) to the account at the node's gateway, so its
 * credits and reputation count for the account. Each button signs in once more with scope contribute (passkey or
 * authenticator code); Rust gets a token for the gateway, hands it to the node program and ends that sign-in.
 * Security: no token or key reaches this page; texts from the gateway are React text (CWE-79); unbinding asks first
 * (NIST AC-2).
 */
function ContributorPanel({ dir, home, go }: { dir: string; home: string; go: (p: PageId) => void }) {
  const app = useApp();
  const ask = useConfirm();
  const [target, setTarget] = useState<ipc.ContributorTarget | null>(null);
  const [waiting, setWaiting] = useState<{ url: string; opened: boolean } | null>(null);
  const [res, setRes] = useState<ipc.ContributorOutcome | null>(null);

  useEffect(() => {
    if (!dir) return setTarget(null);
    void ipc.accountContributorInfo(dir).then((got) => setTarget(got.ok ? got.value : null));
  }, [dir]);

  const act = async (action: ipc.ContributorAction) => {
    if (action === "unbind" && !(await ask({ title: "Unbind this computer's node?", body: "Its future credits and reputation stop counting for your account at this gateway.", yes: "Unbind" }))) return;
    const b = await ipc.accountContributorBegin(dir, home, action);
    if (!b.ok) return app.fail(b.error);
    setWaiting(b.value);
    const got = await ipc.accountContributorWait(dir);
    setWaiting(null);
    if (!got.ok) return app.fail(got.error);
    setRes(got.value);
    if (got.value.ok) app.say(got.value.message); else app.fail(got.value.message);
  };

  return (
    <Panel title="Contribute this computer"
      note="Optional. Bind this computer's node to your account at its gateway so its work counts for you. Each step asks you to sign in with a passkey or an authenticator code; nothing is kept here afterwards.">
      {!target ? (
        <div className="space-y-2 text-sm">
          <p>This computer runs no node with the built-in engine yet. Set one up in Setup (Node, built-in engine) and start it first.</p>
          <Button onClick={() => go("setup")}>Open Setup</Button>
        </div>
      ) : waiting ? (
        <div className="space-y-3 text-sm">
          <p>{waiting.opened ? "Your browser opened the sign-in page. Finish there with your passkey or authenticator code; this page waits up to 5 minutes." : "Open this address in your browser and sign in there; this page waits up to 5 minutes:"}</p>
          <p className="break-all font-mono text-xs select-all">{waiting.url}</p>
          <Button onClick={() => void ipc.accountCancel()}>Cancel</Button>
        </div>
      ) : (
        <div className="space-y-3 text-sm">
          <dl className="grid grid-cols-[10rem_1fr] gap-y-1">
            <dt>Gateway</dt><dd className="font-mono text-xs">{target.gateway_id}</dd>
            {res?.peer_id && <><dt>This node</dt><dd className="font-mono text-xs break-all">{res.peer_id}</dd></>}
            {res?.combined != null && <><dt>Combined score</dt><dd>{res.combined.toFixed(2)} {res.quarantined_nodes > 0 && <Badge tone="warn">{`${res.quarantined_nodes} quarantined`}</Badge>}</dd></>}
          </dl>
          {!target.program_ready && <p><Badge tone="warn">missing</Badge> The node program is not in this setup's native-bin folder.</p>}
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" disabled={!target.program_ready} onClick={() => void act("bind")}>Bind this node to my account</Button>
            <Button disabled={!target.program_ready} onClick={() => void act("status")}>Show my nodes and score</Button>
            <Button disabled={!target.program_ready} onClick={() => void act("unbind")}>Unbind this node</Button>
          </div>
          {res && res.nodes.length > 0 && (
            <table className="w-full text-sm">
              <thead><tr className="text-left"><th>Node</th><th>Peer id</th><th>State</th></tr></thead>
              <tbody>
                {res.nodes.map((n) => (
                  <tr key={n.peer_id}>
                    <td>{n.node || "-"} {n.this_node && <Badge tone="ok">this computer</Badge>}</td>
                    <td className="font-mono text-xs break-all">{n.peer_id}</td>
                    <td>{n.quarantined ? <Badge tone="warn">quarantined</Badge> : n.approved === false ? <Badge>waiting for approval</Badge> : <Badge tone="ok">ok</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {res && !res.ok && <p><Badge tone="warn">refused</Badge> {res.message}</p>}
        </div>
      )}
    </Panel>
  );
}

/**
 * NR-18 "Sign this gateway in": for a gateway that publishes adverts (Setup: Let nodes from the public network join)
 * with the operator sign-in options set. The person signs in at the gateway's account service with a passkey or an
 * authenticator code; Rust hands that sign-in to the gateway, which names its operator on every advert.
 * Security: nothing secret is shown or kept here; texts from the gateway are React text (CWE-79); signing out asks
 * first (NIST AC-2).
 */
function OperatorPanel({ dir, go }: { dir: string; go: (p: PageId) => void }) {
  const app = useApp();
  const ask = useConfirm();
  const [st, setSt] = useState<ipc.OperatorStatus | null>(null);
  const [waiting, setWaiting] = useState<{ url: string; opened: boolean } | null>(null);

  const load = async () => {
    if (!dir) return setSt(null);
    const got = await ipc.accountOperatorStatus(dir);
    if (got.ok) setSt(got.value);
  };
  useEffect(() => { void load(); }, [dir]);

  const signIn = async () => {
    const b = await ipc.accountOperatorBegin(dir);
    if (!b.ok) return app.fail(b.error);
    setWaiting(b.value);
    const got = await ipc.accountOperatorWait(dir);
    setWaiting(null);
    if (!got.ok) return app.fail(got.error);
    setSt(got.value);
    app.say("Your gateway is signed in. Its next adverts name you as its operator.");
  };
  const signOut = async () => {
    if (!(await ask({ title: "Sign the gateway out?", body: "Its adverts stop naming you. Directories that require an operator stop listing it until you sign it in again.", yes: "Sign out" }))) return;
    const got = await ipc.accountOperatorSignOut(dir);
    if (!got.ok) return app.fail(got.error);
    setSt(got.value);
  };

  return (
    <Panel title="Sign this gateway in"
      note="Name yourself as the operator on your gateway's public adverts, so directories can count your gateways. Needs a passkey or an authenticator code on your account.">
      {!st || !st.configured ? (
        <div className="space-y-2 text-sm">
          <p>Your gateway does not name its operator yet. In Setup, turn on Let nodes from the public network join and fill in the operator sign-in options, then Set up and Start.</p>
          <Button onClick={() => go("setup")}>Open Setup</Button>
        </div>
      ) : waiting ? (
        <div className="space-y-3 text-sm">
          <p>{waiting.opened ? "Your browser opened the sign-in page. Finish there with your passkey or authenticator code; this page waits up to 5 minutes." : "Open this address in your browser and sign in there; this page waits up to 5 minutes:"}</p>
          <p className="break-all font-mono text-xs select-all">{waiting.url}</p>
          <Button onClick={() => void ipc.accountCancel()}>Cancel</Button>
        </div>
      ) : (
        <div className="space-y-3 text-sm">
          <dl className="grid grid-cols-[10rem_1fr] gap-y-1">
            <dt>Account service</dt><dd className="break-all">{st.setup?.issuer}</dd>
            <dt>Directory audience</dt><dd className="font-mono text-xs">{st.setup?.audience}</dd>
            <dt>Gateway</dt><dd>{!st.reachable ? <Badge tone="warn">not answering</Badge> : st.last_error ? <><Badge tone="warn">needs attention</Badge> {st.last_error}</> : <Badge tone="ok">publishing</Badge>}</dd>
          </dl>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" disabled={!st.reachable} onClick={() => void signIn()}>Sign this gateway in</Button>
            <Button disabled={!st.reachable} onClick={() => void signOut()}>Sign the gateway out</Button>
            <Button onClick={() => void load()}>Refresh</Button>
          </div>
        </div>
      )}
    </Panel>
  );
}
