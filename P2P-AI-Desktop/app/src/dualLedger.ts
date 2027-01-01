/**
 * dualLedger.ts -- P2P-NEXT-PAY-04: Pure TypeScript dual-ledger logic (Credits + Opt-In Crypto),
 * rate-card calculator, payment-type compatibility matcher, exact BigInt payout splitter, and
 * receipt shape validator/explorer.
 *
 * Parity: exact 13 chains and 12 public exchanges matching P2P-AI-Gateways/Go/internal/gateway/
 * dual_ledger.go, P2P-AI-Gateways/Go/internal/paydual/paydual.go, and P2P-AI-Desktop/core/src/
 * crypto_ledger.rs. Runs under `node --test` with no DOM or React dependencies.
 *
 * Security:
 *   - Client-side preview only: never holds wallets, private keys, or executes transfers.
 *   - validateReceiptShape checks format/bounds only (CWE-20); cryptographic Ed25519 verification
 *     is enforced in Rust (crypto_ledger.rs) and Go (dual_ledger.go / paydual.go).
 *   - filterReceipts uses plain case-insensitive substring matching, never dynamic regex (CWE-1333).
 */

export type LedgerMode = "internal_credits" | "crypto_settlement" | "hybrid";

export type PaymentType =
  | "free"
  | "internal_credits"
  | "crypto_wallet"
  | "auto_pay_session_batch"
  | "prepaid_escrow";

export type ChargingStrategy =
  | "free"
  | "per_token_linear"
  | "per_token_block"
  | "per_tool_call"
  | "per_sandbox_second"
  | "flat_per_run"
  | "hybrid_token_and_tool";

export const LEDGER_MODES: readonly LedgerMode[] = [
  "internal_credits",
  "crypto_settlement",
  "hybrid",
];

export const PAYMENT_TYPES: readonly PaymentType[] = [
  "free",
  "internal_credits",
  "crypto_wallet",
  "auto_pay_session_batch",
  "prepaid_escrow",
];

export const CHARGING_STRATEGIES: readonly ChargingStrategy[] = [
  "free",
  "per_token_linear",
  "per_token_block",
  "per_tool_call",
  "per_sandbox_second",
  "flat_per_run",
  "hybrid_token_and_tool",
];

export interface ChainInfo {
  id: string;
  label: string;
  symbol: string;
}

export const DUAL_LEDGER_CHAINS: readonly ChainInfo[] = [
  { id: "ethereum", label: "Ethereum", symbol: "ETH" },
  { id: "polygon", label: "Polygon", symbol: "POL" },
  { id: "arbitrum", label: "Arbitrum", symbol: "ETH" },
  { id: "optimism", label: "Optimism", symbol: "ETH" },
  { id: "base", label: "Base", symbol: "ETH" },
  { id: "avalanche", label: "Avalanche", symbol: "AVAX" },
  { id: "kite_l1", label: "Kite L1", symbol: "KITE" },
  { id: "bnb_smart_chain", label: "BNB Smart Chain", symbol: "BNB" },
  { id: "sui", label: "Sui", symbol: "SUI" },
  { id: "solana", label: "Solana", symbol: "SOL" },
  { id: "zksync_era", label: "zkSync Era", symbol: "ETH" },
  { id: "linea", label: "Linea", symbol: "ETH" },
  { id: "scroll", label: "Scroll", symbol: "ETH" },
];

export interface ExchangeInfo {
  id: string;
  label: string;
}

export const DUAL_LEDGER_EXCHANGES: readonly ExchangeInfo[] = [
  { id: "coinbase", label: "Coinbase" },
  { id: "binance", label: "Binance" },
  { id: "kraken", label: "Kraken" },
  { id: "okx", label: "OKX" },
  { id: "bybit", label: "Bybit" },
  { id: "kucoin", label: "KuCoin" },
  { id: "gate_io", label: "Gate.io" },
  { id: "bitfinex", label: "Bitfinex" },
  { id: "htx", label: "HTX" },
  { id: "bitget", label: "Bitget" },
  { id: "mexc", label: "MEXC" },
  { id: "crypto_com", label: "Crypto.com" },
];

const CHAIN_ID_SET = new Set(DUAL_LEDGER_CHAINS.map((c) => c.id));
const EXCHANGE_ID_SET = new Set(DUAL_LEDGER_EXCHANGES.map((e) => e.id));
const RECEIPT_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PUBKEY_HEX_RE = /^[0-9a-fA-F]{64}$/;
const SIG_HEX_RE = /^[0-9a-fA-F]{128}$/;
const TX_HASH_RE = /^(?:0x)?[A-Za-z0-9]{16,128}$/;

export interface ProviderRateCard {
  strategy: ChargingStrategy;
  inputPer1MMicroUsd: number;
  outputPer1MMicroUsd: number;
  tokenBlockSize: number;
  inputPerBlockMicroUsd: number;
  outputPerBlockMicroUsd: number;
  perToolCallMicroUsd: number;
  perSandboxSecMicroUsd: number;
  flatPerRunMicroUsd: number;
}

export interface UsageEstimate {
  inputTokens: number;
  outputTokens: number;
  toolCalls: number;
  sandboxSecs: number;
}

export interface ConsumerRateFilter {
  allowedStrategies: readonly ChargingStrategy[];
  maxInputPer1MMicroUsd?: number;
  maxOutputPer1MMicroUsd?: number;
  maxPerToolCallMicroUsd?: number;
  maxPerSandboxSecMicroUsd?: number;
  maxFlatRunMicroUsd?: number;
}

export interface PaymentPreferences {
  walletConnected: boolean;
  autoPayEnabled: boolean;
  allowFreeWithoutWallet: boolean;
  settleAfterSessionEnd: boolean;
  acceptedTypes: readonly PaymentType[];
  acceptedChains: readonly string[];
  acceptedExchanges: readonly string[];
}

export interface PaymentMatchResult {
  compatible: boolean;
  selectedType?: PaymentType;
  selectedChain?: string;
  selectedExchange?: string;
  reason: string;
}

export interface PayoutShare {
  recipientId: string;
  weight: number;
}

export interface PayoutAllocation {
  recipientId: string;
  amountMicroUsd: number;
}

export interface DualReceipt {
  receipt_id: string;
  mode: LedgerMode;
  provider_pubkey_hex: string;
  consumer_pubkey_hex: string;
  prompt_tokens: number;
  completion_tokens: number;
  credits_delta: number;
  crypto_micro_usd: number;
  chain?: string;
  exchange?: string;
  tx_hash?: string;
  provider_sig_hex: string;
  consumer_sig_hex: string;
}

export interface LedgerSummary {
  receiptCount: number;
  creditsBalance: number;
  cryptoEarnedMicroUsd: number;
  cryptoSpentMicroUsd: number;
  byMode: Record<LedgerMode, number>;
}

function clampNonNegInt(n: number): number {
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.trunc(n);
}

/** Exact integer micro-USD charge matching crypto_ledger.rs and dual_ledger.go. */
export function computeRateCardChargeMicroUsd(card: ProviderRateCard, usage: UsageEstimate): number {
  const inTok = BigInt(clampNonNegInt(usage.inputTokens));
  const outTok = BigInt(clampNonNegInt(usage.outputTokens));
  const tools = BigInt(clampNonNegInt(usage.toolCalls));
  const secs = BigInt(clampNonNegInt(usage.sandboxSecs));

  const linear =
    (inTok * BigInt(clampNonNegInt(card.inputPer1MMicroUsd))) / 1_000_000n +
    (outTok * BigInt(clampNonNegInt(card.outputPer1MMicroUsd))) / 1_000_000n;

  const blockSize = BigInt(Math.max(1, clampNonNegInt(card.tokenBlockSize || 1000)));
  const inBlocks = (inTok + blockSize - 1n) / blockSize;
  const outBlocks = (outTok + blockSize - 1n) / blockSize;
  const blockCost =
    inBlocks * BigInt(clampNonNegInt(card.inputPerBlockMicroUsd)) +
    outBlocks * BigInt(clampNonNegInt(card.outputPerBlockMicroUsd));

  const toolCost = tools * BigInt(clampNonNegInt(card.perToolCallMicroUsd));
  const sandboxCost = secs * BigInt(clampNonNegInt(card.perSandboxSecMicroUsd));
  const flatCost = BigInt(clampNonNegInt(card.flatPerRunMicroUsd));

  let total = 0n;
  switch (card.strategy) {
    case "free":
      total = 0n;
      break;
    case "per_token_linear":
      total = linear;
      break;
    case "per_token_block":
      total = blockCost;
      break;
    case "per_tool_call":
      total = toolCost;
      break;
    case "per_sandbox_second":
      total = sandboxCost;
      break;
    case "flat_per_run":
      total = flatCost;
      break;
    case "hybrid_token_and_tool":
      total = linear + blockCost + toolCost + sandboxCost + flatCost;
      break;
  }
  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);
  return Number(total > maxSafe ? maxSafe : total);
}

export function matchesConsumerRateFilter(filter: ConsumerRateFilter, card: ProviderRateCard): boolean {
  if (filter.allowedStrategies.length > 0 && !filter.allowedStrategies.includes(card.strategy)) {
    return false;
  }
  if (filter.maxInputPer1MMicroUsd !== undefined && card.inputPer1MMicroUsd > filter.maxInputPer1MMicroUsd) {
    return false;
  }
  if (filter.maxOutputPer1MMicroUsd !== undefined && card.outputPer1MMicroUsd > filter.maxOutputPer1MMicroUsd) {
    return false;
  }
  if (filter.maxPerToolCallMicroUsd !== undefined && card.perToolCallMicroUsd > filter.maxPerToolCallMicroUsd) {
    return false;
  }
  if (filter.maxPerSandboxSecMicroUsd !== undefined && card.perSandboxSecMicroUsd > filter.maxPerSandboxSecMicroUsd) {
    return false;
  }
  if (filter.maxFlatRunMicroUsd !== undefined && card.flatPerRunMicroUsd > filter.maxFlatRunMicroUsd) {
    return false;
  }
  return true;
}

/** Matches consumer and provider payment preferences; free & internal_credits work without a wallet. */
export function matchPaymentCompatibility(
  consumer: PaymentPreferences,
  provider: PaymentPreferences,
): PaymentMatchResult {
  for (const pt of consumer.acceptedTypes) {
    if (!provider.acceptedTypes.includes(pt)) continue;
    if (pt === "free") {
      if (consumer.allowFreeWithoutWallet || consumer.walletConnected) {
        return { compatible: true, selectedType: "free", reason: "matched free tier (no wallet required)" };
      }
      continue;
    }
    if (pt === "internal_credits") {
      return {
        compatible: true,
        selectedType: "internal_credits",
        reason: "matched internal credits ledger (no wallet required)",
      };
    }
    if (pt === "auto_pay_session_batch" && !consumer.autoPayEnabled) {
      continue;
    }
    if (!consumer.walletConnected) {
      continue;
    }
    const chain = consumer.acceptedChains.find((c) => CHAIN_ID_SET.has(c) && provider.acceptedChains.includes(c));
    const exchange = consumer.acceptedExchanges.find((e) => EXCHANGE_ID_SET.has(e) && provider.acceptedExchanges.includes(e));
    if (chain || exchange) {
      return {
        compatible: true,
        selectedType: pt,
        selectedChain: chain,
        selectedExchange: exchange,
        reason: pt === "auto_pay_session_batch"
          ? "matched opt-in auto-pay post-session batch rail"
          : "matched crypto payment rail",
      };
    }
  }
  return {
    compatible: false,
    reason: "no mutually compatible payment type, chain, or exchange",
  };
}

/**
 * Exact integer payout split using BigInt arithmetic. Assigns any division remainder to the first
 * recipient so sum(amountMicroUsd) === totalMicroUsd (matches crypto_ledger.rs).
 */
export function distributeBatchPayout(totalMicroUsd: number, shares: readonly PayoutShare[]): PayoutAllocation[] {
  const safeTotal = BigInt(clampNonNegInt(totalMicroUsd));
  if (shares.length === 0) return [];
  const weights = shares.map((s) => BigInt(clampNonNegInt(s.weight)));
  const totalWeight = weights.reduce((acc, w) => acc + w, 0n);
  if (totalWeight === 0n) return [];

  let distributed = 0n;
  const amounts = weights.map((w) => {
    const amt = (safeTotal * w) / totalWeight;
    distributed += amt;
    return amt;
  });
  const rem = safeTotal - distributed;
  if (rem > 0n) {
    amounts[0] += rem;
  }
  return shares.map((s, i) => ({
    recipientId: s.recipientId,
    amountMicroUsd: Number(amounts[i]),
  }));
}

/**
 * Strict shape-only validation for displaying dual-copy receipts in the desktop preview.
 * Cryptographic Ed25519 signature verification stays in Rust (crypto_ledger.rs) and Go (dual_ledger.go).
 */
export function validateReceiptShape(r: DualReceipt): { ok: true } | { ok: false; error: string } {
  if (!RECEIPT_ID_RE.test(r.receipt_id)) {
    return { ok: false, error: "Receipt ID must be 1-128 ASCII letters, digits, '.', '_', ':' or '-'." };
  }
  if (!LEDGER_MODES.includes(r.mode)) {
    return { ok: false, error: "Mode must be internal_credits, crypto_settlement, or hybrid." };
  }
  if (!PUBKEY_HEX_RE.test(r.provider_pubkey_hex) || !PUBKEY_HEX_RE.test(r.consumer_pubkey_hex)) {
    return { ok: false, error: "Provider and consumer keys must be 32-byte hex Ed25519 keys." };
  }
  if (r.provider_pubkey_hex.toLowerCase() === r.consumer_pubkey_hex.toLowerCase()) {
    return { ok: false, error: "Provider and consumer keys must differ." };
  }
  if (!SIG_HEX_RE.test(r.provider_sig_hex) || !SIG_HEX_RE.test(r.consumer_sig_hex)) {
    return { ok: false, error: "Both Ed25519 signatures must be 64-byte hex strings." };
  }
  if (r.chain && !CHAIN_ID_SET.has(r.chain)) {
    return { ok: false, error: "Unsupported settlement chain." };
  }
  if (r.exchange && !EXCHANGE_ID_SET.has(r.exchange)) {
    return { ok: false, error: "Unsupported public exchange." };
  }
  if (r.tx_hash && !TX_HASH_RE.test(r.tx_hash)) {
    return { ok: false, error: "Transaction hash must be 16-128 alphanumeric chars (optional 0x prefix)." };
  }
  if (!Number.isSafeInteger(r.prompt_tokens) || r.prompt_tokens < 0 ||
      !Number.isSafeInteger(r.completion_tokens) || r.completion_tokens < 0 ||
      !Number.isSafeInteger(r.credits_delta) ||
      !Number.isSafeInteger(r.crypto_micro_usd) || r.crypto_micro_usd < 0) {
    return { ok: false, error: "Token, credit, and crypto fields must be bounded integers." };
  }
  return { ok: true };
}

/** Case-insensitive plain substring filter over receipts (no regex, CWE-1333). */
export function filterReceipts(
  receipts: readonly DualReceipt[],
  opts: { mode?: string; chain?: string; query?: string },
): DualReceipt[] {
  const mode = (opts.mode ?? "all").trim().toLowerCase();
  const chain = (opts.chain ?? "all").trim().toLowerCase();
  const needle = (opts.query ?? "").trim().toLowerCase();
  return receipts.filter((r) => {
    if (mode !== "" && mode !== "all" && r.mode !== mode) return false;
    if (chain !== "" && chain !== "all" && (r.chain ?? "") !== chain) return false;
    if (!needle) return true;
    return (
      r.receipt_id.toLowerCase().includes(needle) ||
      (r.chain ?? "").toLowerCase().includes(needle) ||
      (r.exchange ?? "").toLowerCase().includes(needle) ||
      (r.tx_hash ?? "").toLowerCase().includes(needle) ||
      r.provider_pubkey_hex.toLowerCase().includes(needle) ||
      r.consumer_pubkey_hex.toLowerCase().includes(needle)
    );
  });
}

/** Rolls up credits and crypto totals for a single owner key from shape-valid, unique receipt IDs. */
export function summarizeLedger(receipts: readonly DualReceipt[], ownerPubkeyHex: string): LedgerSummary {
  const owner = ownerPubkeyHex.toLowerCase();
  const seen = new Set<string>();
  const byMode: Record<LedgerMode, number> = {
    internal_credits: 0,
    crypto_settlement: 0,
    hybrid: 0,
  };
  let creditsBalance = 0;
  let cryptoEarnedMicroUsd = 0;
  let cryptoSpentMicroUsd = 0;

  for (const r of receipts) {
    if (!validateReceiptShape(r).ok || seen.has(r.receipt_id)) continue;
    seen.add(r.receipt_id);
    byMode[r.mode] += 1;
    if (owner && r.provider_pubkey_hex.toLowerCase() === owner) {
      creditsBalance += r.credits_delta;
      cryptoEarnedMicroUsd += r.crypto_micro_usd;
    } else if (owner && r.consumer_pubkey_hex.toLowerCase() === owner) {
      creditsBalance -= r.credits_delta;
      cryptoSpentMicroUsd += r.crypto_micro_usd;
    }
  }
  return {
    receiptCount: seen.size,
    creditsBalance,
    cryptoEarnedMicroUsd,
    cryptoSpentMicroUsd,
    byMode,
  };
}

/** Exact integer micro-USD display without floating-point rounding drift. */
export function formatMicroUsd(microUsd: number): string {
  const n = BigInt(clampNonNegInt(microUsd));
  const dollars = n / 1_000_000n;
  const frac = (n % 1_000_000n).toString().padStart(6, "0");
  return `$${dollars.toString()}.${frac}`;
}

/** Synthetic low-entropy sample receipts for UI exploration (explicitly not live data or real keys). */
export function samplePreviewReceipts(): DualReceipt[] {
  const providerKey = "a".repeat(64);
  const consumerKey = "b".repeat(64);
  const providerSig = "c".repeat(128);
  const consumerSig = "d".repeat(128);
  return [
    {
      receipt_id: "sample-credits-1",
      mode: "internal_credits",
      provider_pubkey_hex: providerKey,
      consumer_pubkey_hex: consumerKey,
      prompt_tokens: 1200,
      completion_tokens: 300,
      credits_delta: 150,
      crypto_micro_usd: 0,
      provider_sig_hex: providerSig,
      consumer_sig_hex: consumerSig,
    },
    {
      receipt_id: "sample-hybrid-2",
      mode: "hybrid",
      provider_pubkey_hex: providerKey,
      consumer_pubkey_hex: consumerKey,
      prompt_tokens: 4000,
      completion_tokens: 1000,
      credits_delta: 200,
      crypto_micro_usd: 1500,
      chain: "base",
      exchange: "coinbase",
      tx_hash: "0x" + "0".repeat(32),
      provider_sig_hex: providerSig,
      consumer_sig_hex: consumerSig,
    },
    {
      receipt_id: "sample-crypto-3",
      mode: "crypto_settlement",
      provider_pubkey_hex: consumerKey,
      consumer_pubkey_hex: providerKey,
      prompt_tokens: 2000,
      completion_tokens: 500,
      credits_delta: 0,
      crypto_micro_usd: 750,
      chain: "zksync_era",
      exchange: "kucoin",
      tx_hash: "0x" + "1".repeat(32),
      provider_sig_hex: providerSig,
      consumer_sig_hex: consumerSig,
    },
  ];
}
