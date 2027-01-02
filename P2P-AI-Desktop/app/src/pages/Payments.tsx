/**
 * pages/Payments.tsx -- the "Payment receipts" page (row P2P-NEXT-PAY-04; docs/features/payment-receipts.md).
 *
 * Purpose: show the signed usage receipts this gateway holds and let a person look one up: who served whom (short key
 * ids), tokens, credits and recorded crypto amounts. It says plainly that nothing is paid from here.
 *
 * Trust boundary: everything comes from Rust (core payments.rs), which holds the admin key, checks both signatures of
 * every receipt and cleans and cuts all text. It is rendered as React text only (CWE-79).
 * Security: read-only; the admin key never reaches the webview (CWE-522). No inline style (strict CSP, ASVS V14.4).
 * Dependencies: react, the app's ui components, ipc.ts, view.ts and Gateway.tsx's shared helpers.
 */
import { useState } from "react";
import * as ipc from "../ipc.ts";
import { compact } from "../view.ts";
import { Panel } from "../components/ui/index.tsx";
import { Controls, NO_DIR, Stat, useRead } from "./Gateway.tsx";

/** Micro-dollars as dollars: two places for whole cents, else six. */
const usd = (micro: number) => `$${(micro / 1_000_000).toFixed(micro % 10_000 === 0 ? 2 : 6)}`;

export function PaymentsPage() {
  const { dir, value: p, load, auto, setAuto } = useRead(ipc.gatewayPayments);
  const [find, setFind] = useState("");
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const q = find.trim().toLowerCase();
  const rows = (p?.receipts ?? []).filter((r) => !q || [r.receipt_id, r.provider, r.consumer, r.tx_hash, r.chain].some((x) => x.toLowerCase().includes(q)));
  return (
    <>
      <Panel
        title="Recorded in receipts"
        note="Nothing is charged or paid from these records: settlement on a blockchain is off. The gateway keeps receipts in memory, so they are gone after a restart."
        actions={<Controls auto={auto} setAuto={setAuto} load={load} />}
      >
        {p && (
          <div className="flex flex-wrap gap-3">
            <Stat label="Receipts checked" value={String(p.receipts.length)} sub={p.refused ? `${p.refused} left out: a signature or field did not hold` : "both signatures hold"} />
            <Stat label="Tokens" value={compact(p.prompt_tokens + p.completion_tokens)} sub={`${compact(p.prompt_tokens)} in, ${compact(p.completion_tokens)} out`} />
            <Stat label="Credits" value={String(p.credits)} />
            <Stat label="Crypto amount" value={usd(p.crypto_micro_usd)} sub="recorded, not paid" />
          </div>
        )}
      </Panel>
      <Panel title="Receipts" note={p ? `${rows.length} of ${p.held} held shown, newest first.` : "Reading the gateway."}>
        <label className="flex flex-col gap-1 text-[13px]">
          <span className="text-muted">Find by receipt id, key, chain or transaction</span>
          <input className="rounded-md border border-line bg-well px-2 py-1" value={find} onChange={(e) => setFind(e.target.value)} />
        </label>
        {rows.length === 0 ? (
          <p className="m-0 text-[13px] text-muted">{!p ? "" : p.receipts.length === 0 ? "No receipt yet." : "No receipt matches."}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <caption className="sr-only">Signed usage receipts</caption>
              <thead><tr><th>Receipt</th><th>Provider</th><th>Consumer</th><th>Tokens</th><th>Credits</th><th>Crypto</th><th>Chain</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.receipt_id}>
                    <td className="font-mono">{r.receipt_id}</td><td className="font-mono">{r.provider}</td><td className="font-mono">{r.consumer}</td>
                    <td>{compact(r.prompt_tokens + r.completion_tokens)}</td><td>{r.credits_delta}</td>
                    <td>{r.crypto_micro_usd ? usd(r.crypto_micro_usd) : "none"}</td><td title={r.tx_hash}>{r.chain || "none"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}
