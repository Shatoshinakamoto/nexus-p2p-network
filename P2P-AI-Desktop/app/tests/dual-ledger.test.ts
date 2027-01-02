import assert from "node:assert/strict";
import test from "node:test";
import {
  computeRateCardChargeMicroUsd,
  distributeBatchPayout,
  DUAL_LEDGER_CHAINS,
  DUAL_LEDGER_EXCHANGES,
  filterReceipts,
  formatMicroUsd,
  matchesConsumerRateFilter,
  matchPaymentCompatibility,
  samplePreviewReceipts,
  summarizeLedger,
  validateReceiptShape,
} from "../src/dualLedger.ts";
import {
  buildDualLedgerRequest,
  invokeGatewayRoute,
  parseDualLedgerResponse,
} from "../src/waitDagGateway.ts";

test("matches exact 13 chains and 12 public exchanges from gateway/core", () => {
  assert.equal(DUAL_LEDGER_CHAINS.length, 13);
  assert.equal(DUAL_LEDGER_EXCHANGES.length, 12);
  const chainIds = DUAL_LEDGER_CHAINS.map((c) => c.id);
  assert.ok(chainIds.includes("kite_l1"));
  assert.ok(chainIds.includes("sui"));
  assert.ok(chainIds.includes("bnb_smart_chain"));
  assert.ok(chainIds.includes("zksync_era"));
  assert.equal(new Set(chainIds).size, 13);
  assert.equal(new Set(DUAL_LEDGER_EXCHANGES.map((e) => e.id)).size, 12);
});

test("free and internal_credits pair without a wallet; auto-pay stays opt-in", () => {
  const provider = {
    walletConnected: true,
    autoPayEnabled: true,
    allowFreeWithoutWallet: true,
    settleAfterSessionEnd: true,
    acceptedTypes: ["free", "internal_credits", "crypto_wallet", "auto_pay_session_batch"] as const,
    acceptedChains: ["base"],
    acceptedExchanges: ["coinbase"],
  };
  const freeNoWallet = matchPaymentCompatibility(
    {
      walletConnected: false,
      autoPayEnabled: false,
      allowFreeWithoutWallet: true,
      settleAfterSessionEnd: true,
      acceptedTypes: ["free", "crypto_wallet"],
      acceptedChains: ["base"],
      acceptedExchanges: ["coinbase"],
    },
    provider,
  );
  assert.equal(freeNoWallet.compatible, true);
  assert.equal(freeNoWallet.selectedType, "free");

  const autoPayOff = matchPaymentCompatibility(
    {
      walletConnected: true,
      autoPayEnabled: false,
      allowFreeWithoutWallet: true,
      settleAfterSessionEnd: true,
      acceptedTypes: ["auto_pay_session_batch"],
      acceptedChains: ["base"],
      acceptedExchanges: [],
    },
    provider,
  );
  assert.equal(autoPayOff.compatible, false);

  const autoPayOn = matchPaymentCompatibility(
    {
      walletConnected: true,
      autoPayEnabled: true,
      allowFreeWithoutWallet: true,
      settleAfterSessionEnd: true,
      acceptedTypes: ["auto_pay_session_batch"],
      acceptedChains: ["base"],
      acceptedExchanges: [],
    },
    provider,
  );
  assert.equal(autoPayOn.compatible, true);
  assert.equal(autoPayOn.selectedChain, "base");
});

test("rate card calculation, consumer filter, and exact BigInt payout splits", () => {
  const blockCard = {
    strategy: "per_token_block" as const,
    inputPer1MMicroUsd: 0,
    outputPer1MMicroUsd: 0,
    tokenBlockSize: 1000,
    inputPerBlockMicroUsd: 500,
    outputPerBlockMicroUsd: 1000,
    perToolCallMicroUsd: 0,
    perSandboxSecMicroUsd: 0,
    flatPerRunMicroUsd: 0,
  };
  assert.equal(
    computeRateCardChargeMicroUsd(blockCard, { inputTokens: 1500, outputTokens: 500, toolCalls: 0, sandboxSecs: 0 }),
    2000,
  );
  assert.equal(matchesConsumerRateFilter({ allowedStrategies: ["free", "per_token_block"] }, blockCard), true);
  assert.equal(matchesConsumerRateFilter({ allowedStrategies: ["free"] }, blockCard), false);

  const split = distributeBatchPayout(1000, [
    { recipientId: "top", weight: 63 },
    { recipientId: "mid", weight: 21 },
    { recipientId: "tools", weight: 16 },
  ]);
  assert.equal(split.reduce((s, x) => s + x.amountMicroUsd, 0), 1000);
  assert.equal(split[0].amountMicroUsd, 630);

  const uneven = distributeBatchPayout(10, [
    { recipientId: "a", weight: 1 },
    { recipientId: "b", weight: 1 },
    { recipientId: "c", weight: 1 },
  ]);
  assert.equal(uneven.reduce((s, x) => s + x.amountMicroUsd, 0), 10);
  assert.equal(uneven[0].amountMicroUsd, 4);
  assert.equal(formatMicroUsd(1_000_042), "$1.000042");
});

test("receipt shape validator, plain substring filter, and dual-ledger summary", () => {
  const samples = samplePreviewReceipts();
  for (const r of samples) {
    assert.equal(validateReceiptShape(r).ok, true, r.receipt_id);
  }
  const sameParty = { ...samples[0], consumer_pubkey_hex: samples[0].provider_pubkey_hex };
  assert.equal(validateReceiptShape(sameParty).ok, false);
  const badChain = { ...samples[1], chain: "unknown_chain" };
  assert.equal(validateReceiptShape(badChain).ok, false);
  const badSig = { ...samples[0], provider_sig_hex: "not-hex" };
  assert.equal(validateReceiptShape(badSig).ok, false);

  assert.equal(filterReceipts(samples, { mode: "hybrid" }).length, 1);
  assert.equal(filterReceipts(samples, { chain: "zksync_era" }).length, 1);
  assert.equal(filterReceipts(samples, { query: "(a+)+$" }).length, 0);

  const sum = summarizeLedger([...samples, samples[0]], "a".repeat(64));
  assert.equal(sum.receiptCount, 3);
  assert.equal(sum.creditsBalance, 350);
  assert.equal(sum.cryptoEarnedMicroUsd, 1500);
  assert.equal(sum.cryptoSpentMicroUsd, 750);
});

test("dual_ledger command + card pipeline reports real count, offline error, and 429 load-shed", async () => {
  const req = buildDualLedgerRequest();
  assert.equal(req.method, "GET");
  assert.equal(req.path, "/v1/p2p/ledger/dual");

  const chains = DUAL_LEDGER_CHAINS.map((c) => c.id);
  const exchanges = DUAL_LEDGER_EXCHANGES.map((e) => e.id);

  // Live 200 payload with real receipt_count=7 (not hardcoded 0).
  const ok = await invokeGatewayRoute(
    async () => ({
      ok: true,
      value: {
        status: 200,
        body: {
          supported_chains: chains,
          supported_exchanges: exchanges,
          receipt_count: 7,
        },
      },
    }),
    parseDualLedgerResponse,
  );
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.value.receiptCount, 7);
    assert.equal(ok.value.defaultWallets, 0);
    assert.equal(ok.value.chainParityOk, true);
    assert.equal(ok.value.exchangeParityOk, true);
  }

  // Extra unknown keys fail closed so backend/UI schema cannot silently drift.
  const badKeys = await invokeGatewayRoute(
    async () => ({
      ok: true,
      value: {
        status: 200,
        body: {
          supported_chains: chains,
          supported_exchanges: exchanges,
          receipt_count: 1,
          unexpected_field: 99,
        },
      },
    }),
    parseDualLedgerResponse,
  );
  assert.equal(badKeys.ok, false);

  // Unreachable gateway surfaces an error (never claims synced with 0 receipts).
  const offline = await invokeGatewayRoute(
    async () => ({ ok: false, error: "gateway unreachable" }),
    parseDualLedgerResponse,
  );
  assert.equal(offline.ok, false);

  // HTTP 429 surfaces rate_limited + Retry-After seconds.
  const shed = await invokeGatewayRoute(
    async () => ({
      ok: true,
      value: {
        status: 429,
        retry_after_secs: 4,
        body: { error: { code: "rate_limited", message: "busy" } },
      },
    }),
    parseDualLedgerResponse,
  );
  assert.equal(shed.ok, false);
  if (!shed.ok) {
    assert.equal(shed.error.kind, "rate_limited");
    assert.equal(shed.error.retryAfterSecs, 4);
  }
});
