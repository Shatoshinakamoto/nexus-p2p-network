/**
 * components/DualLedgerCard.tsx -- P2P-NEXT-PAY-04: Picker-first Rent/Earn Crypto configurator,
 * dual-ledger viewer (Internal Credits + Opt-In Crypto), payout split preview, and receipt explorer.
 *
 * Security:
 *   - Preview-only until live Tauri IPC wiring to /v1/p2p/ledger/dual lands: holds no wallets,
 *     keys, or signing capability, and never fabricates live earnings or balances.
 *   - Free-without-wallet is enabled by default; opt-in auto-pay starts disabled.
 *   - Renders all identifiers and filter values as React text only (CWE-79), with no inline styles
 *     (CSP style-src 'self'), no <img>, and no <i> elements.
 */
import { useMemo, useState } from "react";
import {
  CHARGING_STRATEGIES,
  computeRateCardChargeMicroUsd,
  distributeBatchPayout,
  DUAL_LEDGER_CHAINS,
  DUAL_LEDGER_EXCHANGES,
  filterReceipts,
  formatMicroUsd,
  LEDGER_MODES,
  matchPaymentCompatibility,
  samplePreviewReceipts,
  summarizeLedger,
  validateReceiptShape,
  type ChargingStrategy,
  type DualReceipt,
  type PaymentType,
} from "../dualLedger.ts";
import { Badge, Button, Checkbox, Field, Panel, Select, TextInput } from "./ui/index.tsx";

const DEFAULT_SHARES = [
  { recipientId: "primary-model-node", weight: 63 },
  { recipientId: "small-router-node", weight: 21 },
  { recipientId: "tool-sandbox-node", weight: 16 },
] as const;

export function DualLedgerCard() {
  const [walletConnected, setWalletConnected] = useState(false);
  const [autoPayEnabled, setAutoPayEnabled] = useState(false);
  const [paymentType, setPaymentType] = useState<PaymentType>("free");
  const [strategy, setStrategy] = useState<ChargingStrategy>("free");
  const [chain, setChain] = useState("base");
  const [exchange, setExchange] = useState("coinbase");
  const [ratePer1M, setRatePer1M] = useState(250000);
  const [perToolMicro, setPerToolMicro] = useState(250);
  const [sampleLoaded, setSampleLoaded] = useState(false);
  const [modeFilter, setModeFilter] = useState("all");
  const [chainFilter, setChainFilter] = useState("all");
  const [query, setQuery] = useState("");

  const receipts: DualReceipt[] = useMemo(
    () => (sampleLoaded ? samplePreviewReceipts() : []),
    [sampleLoaded],
  );
  const ownerPreviewKey = "a".repeat(64);
  const summary = useMemo(
    () => summarizeLedger(receipts, ownerPreviewKey),
    [receipts],
  );
  const visibleReceipts = useMemo(
    () => filterReceipts(receipts, { mode: modeFilter, chain: chainFilter, query }),
    [receipts, modeFilter, chainFilter, query],
  );

  const match = useMemo(
    () =>
      matchPaymentCompatibility(
        {
          walletConnected,
          autoPayEnabled,
          allowFreeWithoutWallet: true,
          settleAfterSessionEnd: true,
          acceptedTypes: [paymentType],
          acceptedChains: [chain],
          acceptedExchanges: [exchange],
        },
        {
          walletConnected: true,
          autoPayEnabled: true,
          allowFreeWithoutWallet: true,
          settleAfterSessionEnd: true,
          acceptedTypes: ["free", "internal_credits", "crypto_wallet", "auto_pay_session_batch", "prepaid_escrow"],
          acceptedChains: DUAL_LEDGER_CHAINS.map((c) => c.id),
          acceptedExchanges: DUAL_LEDGER_EXCHANGES.map((e) => e.id),
        },
      ),
    [walletConnected, autoPayEnabled, paymentType, chain, exchange],
  );

  const estimatedMicroUsd = useMemo(
    () =>
      computeRateCardChargeMicroUsd(
        {
          strategy,
          inputPer1MMicroUsd: ratePer1M,
          outputPer1MMicroUsd: ratePer1M,
          tokenBlockSize: 1000,
          inputPerBlockMicroUsd: 500,
          outputPerBlockMicroUsd: 1000,
          perToolCallMicroUsd: perToolMicro,
          perSandboxSecMicroUsd: 50,
          flatPerRunMicroUsd: 1000,
        },
        { inputTokens: 4000, outputTokens: 1000, toolCalls: 2, sandboxSecs: 10 },
      ),
    [strategy, ratePer1M, perToolMicro],
  );

  const splits = useMemo(
    () => distributeBatchPayout(estimatedMicroUsd, DEFAULT_SHARES),
    [estimatedMicroUsd],
  );

  return (
    <Panel
      title="Dual-ledger & Rent/Earn Crypto (preview)"
      note="Internal Credits remain preserved with no money required. Opt-in crypto rails (13 chains, 12 public exchanges) stay disabled until you connect a wallet and enable auto-pay. Live gateway /v1/p2p/ledger/dual IPC wiring is pending, so no live balances or transfers are executed here."
      actions={
        <div className="flex flex-wrap gap-2">
          <Badge round tone="info">Preview only</Badge>
          <Button onClick={() => setSampleLoaded((v) => !v)}>
            {sampleLoaded ? "Clear sample vector" : "Load sample vector"}
          </Button>
        </div>
      }
    >
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Receipts</div>
          <div className="text-lg font-bold">{sampleLoaded ? `${summary.receiptCount} sample` : "0 live"}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Internal Credits</div>
          <div className="text-lg font-bold">{summary.creditsBalance}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Crypto Earned</div>
          <div className="text-lg font-bold">{formatMicroUsd(summary.cryptoEarnedMicroUsd)}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Crypto Spent</div>
          <div className="text-lg font-bold">{formatMicroUsd(summary.cryptoSpentMicroUsd)}</div>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <Field label="Payment mode">
          <Select value={paymentType} onChange={(e) => setPaymentType(e.target.value as PaymentType)}>
            <option value="free">Free (no wallet)</option>
            <option value="internal_credits">Internal Credits (no wallet)</option>
            <option value="crypto_wallet">Crypto Wallet (opt-in)</option>
            <option value="auto_pay_session_batch">Auto-Pay Session Batch</option>
            <option value="prepaid_escrow">Prepaid Escrow</option>
          </Select>
        </Field>
        <Field label="Charging strategy">
          <Select value={strategy} onChange={(e) => setStrategy(e.target.value as ChargingStrategy)}>
            {CHARGING_STRATEGIES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </Select>
        </Field>
        <Field label="Chain (13 supported)">
          <Select value={chain} onChange={(e) => setChain(e.target.value)}>
            {DUAL_LEDGER_CHAINS.map((c) => (
              <option key={c.id} value={c.id}>{`${c.label} (${c.symbol})`}</option>
            ))}
          </Select>
        </Field>
        <Field label="Exchange (12 supported)">
          <Select value={exchange} onChange={(e) => setExchange(e.target.value)}>
            {DUAL_LEDGER_EXCHANGES.map((ex) => (
              <option key={ex.id} value={ex.id}>{ex.label}</option>
            ))}
          </Select>
        </Field>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Token rate (micro-USD per 1M)">
          <TextInput
            type="number"
            min={0}
            value={String(ratePer1M)}
            onChange={(e) => setRatePer1M(Math.max(0, Math.trunc(Number(e.target.value) || 0)))}
          />
        </Field>
        <Field label="Per-tool rate (micro-USD)">
          <TextInput
            type="number"
            min={0}
            value={String(perToolMicro)}
            onChange={(e) => setPerToolMicro(Math.max(0, Math.trunc(Number(e.target.value) || 0)))}
          />
        </Field>
      </div>

      <div className="flex flex-wrap gap-4">
        <Checkbox
          label="Simulate wallet connected"
          hint="Off by default. Free and internal credit modes work without a wallet."
          checked={walletConnected}
          onChange={setWalletConnected}
        />
        <Checkbox
          label="Opt-in auto-pay (session-end batch)"
          hint="Off by default. Requires explicit purchase agreement and spending caps."
          checked={autoPayEnabled}
          onChange={setAutoPayEnabled}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        <Badge round tone={match.compatible ? "ok" : "warn"}>
          {match.compatible ? `Match: ${match.selectedType}` : "Incompatible"}
        </Badge>
        <span className="text-muted">
          {`${match.reason} · Sample 4k/1k tok + 2 tools + 10s sandbox = ${formatMicroUsd(estimatedMicroUsd)}`}
        </span>
      </div>

      {estimatedMicroUsd > 0 && (
        <div className="rounded-lg border border-line bg-well p-3 text-xs text-muted">
          <div className="mb-1 font-semibold text-fg">Deterministic payout split preview (exact sum)</div>
          <div className="flex flex-wrap gap-4">
            {splits.map((s) => (
              <span key={s.recipientId} className="font-mono">
                {`${s.recipientId}: ${formatMicroUsd(s.amountMicroUsd)}`}
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="Filter mode">
          <Select value={modeFilter} onChange={(e) => setModeFilter(e.target.value)}>
            <option value="all">all modes</option>
            {LEDGER_MODES.map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </Select>
        </Field>
        <Field label="Filter chain">
          <Select value={chainFilter} onChange={(e) => setChainFilter(e.target.value)}>
            <option value="all">all chains</option>
            {DUAL_LEDGER_CHAINS.map((c) => (
              <option key={c.id} value={c.id}>{c.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Search receipts" hint="Plain text match on ID, chain, exchange, tx hash, or key prefix.">
          <TextInput value={query} placeholder="e.g. base, kucoin, sample" onChange={(e) => setQuery(e.target.value)} />
        </Field>
      </div>

      {visibleReceipts.length === 0 ? (
        <p className="m-0 text-[13px] text-muted">
          {sampleLoaded
            ? "No sample receipts match the current filter."
            : "No live receipts loaded (gateway /v1/p2p/ledger/dual IPC wiring is pending). Use Load sample vector to inspect receipt filtering and shape checks."}
        </p>
      ) : (
        <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
          <table className="w-full min-w-[600px] border-collapse text-[13px]">
            <thead>
              <tr className="bg-well text-left text-xs font-semibold text-muted">
                <th className="px-4 py-2.5">Receipt</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Chain / Exchange</th>
                <th className="px-4 py-2.5">Credits</th>
                <th className="px-4 py-2.5">Crypto</th>
                <th className="px-4 py-2.5">Shape</th>
              </tr>
            </thead>
            <tbody>
              {visibleReceipts.map((r) => {
                const shape = validateReceiptShape(r);
                return (
                  <tr key={r.receipt_id} className="border-t border-line">
                    <td className="px-4 py-2.5 font-mono text-xs">{r.receipt_id}</td>
                    <td className="px-4 py-2.5">{r.mode}</td>
                    <td className="px-4 py-2.5">{[r.chain, r.exchange].filter(Boolean).join(" / ") || "-"}</td>
                    <td className="px-4 py-2.5">{r.credits_delta}</td>
                    <td className="px-4 py-2.5">{formatMicroUsd(r.crypto_micro_usd)}</td>
                    <td className="px-4 py-2.5">
                      <Badge round tone={shape.ok ? "ok" : "warn"}>
                        {shape.ok ? "valid shape (sample)" : "invalid"}
                      </Badge>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
