//! Multi-Chain & 12-Exchange Dual-Ledger Economic Ecosystem (`P2P-NEXT-PAY-*`).
//! No external ZettaBlock service dependency: natively supports 12+ public
//! blockchains, 12 public crypto exchanges, free services without a wallet,
//! opt-in auto-payments, explicit purchase agreement, post-session batch
//! charging for cheaper totals, automatic payment-type pairing, and automatic
//! multi-contributor payment distribution.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerMode {
    InternalCredits,
    CryptoSettlement,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportedChain {
    Ethereum,
    Polygon,
    Arbitrum,
    Optimism,
    Base,
    Avalanche,
    KiteL1,
    BnbSmartChain,
    Sui,
    Solana,
    // Wire name must match the gateway's registry (dual_ledger.go "zksync_era"); plain
    // snake_case would give "zk_sync_era" and the two sides would disagree.
    #[serde(rename = "zksync_era")]
    ZkSyncEra,
    Linea,
    Scroll,
}

pub fn supported_chains() -> &'static [SupportedChain] {
    &[
        SupportedChain::Ethereum,
        SupportedChain::Polygon,
        SupportedChain::Arbitrum,
        SupportedChain::Optimism,
        SupportedChain::Base,
        SupportedChain::Avalanche,
        SupportedChain::KiteL1,
        SupportedChain::BnbSmartChain,
        SupportedChain::Sui,
        SupportedChain::Solana,
        SupportedChain::ZkSyncEra,
        SupportedChain::Linea,
        SupportedChain::Scroll,
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicExchange {
    Coinbase,
    Binance,
    Kraken,
    Okx,
    Bybit,
    // Gateway wire name "kucoin" (snake_case alone would give "ku_coin").
    #[serde(rename = "kucoin")]
    KuCoin,
    GateIo,
    Bitfinex,
    Htx,
    Bitget,
    Mexc,
    CryptoCom,
}

pub fn supported_exchanges() -> &'static [PublicExchange] {
    &[
        PublicExchange::Coinbase,
        PublicExchange::Binance,
        PublicExchange::Kraken,
        PublicExchange::Okx,
        PublicExchange::Bybit,
        PublicExchange::KuCoin,
        PublicExchange::GateIo,
        PublicExchange::Bitfinex,
        PublicExchange::Htx,
        PublicExchange::Bitget,
        PublicExchange::Mexc,
        PublicExchange::CryptoCom,
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentType {
    Free,
    InternalCredits,
    CryptoWallet,
    AutoPaySessionBatch,
    PrepaidEscrow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargingStrategy {
    Free,
    PerTokenLinear,
    PerTokenBlock,
    PerToolCall,
    PerSandboxSecond,
    FlatPerRun,
    HybridTokenAndTool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRateCard {
    pub strategy: ChargingStrategy,
    pub input_per_1m_micro_usd: u64,
    pub output_per_1m_micro_usd: u64,
    pub token_block_size: u64,
    pub input_per_block_micro_usd: u64,
    pub output_per_block_micro_usd: u64,
    pub per_tool_call_micro_usd: u64,
    pub per_sandbox_sec_micro_usd: u64,
    pub flat_per_run_micro_usd: u64,
}

impl Default for ProviderRateCard {
    fn default() -> Self {
        Self {
            strategy: ChargingStrategy::Free,
            input_per_1m_micro_usd: 0,
            output_per_1m_micro_usd: 0,
            token_block_size: 1_000,
            input_per_block_micro_usd: 0,
            output_per_block_micro_usd: 0,
            per_tool_call_micro_usd: 0,
            per_sandbox_sec_micro_usd: 0,
            flat_per_run_micro_usd: 0,
        }
    }
}

impl ProviderRateCard {
    pub fn compute_charge_micro_usd(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        tool_calls: u64,
        sandbox_secs: u64,
    ) -> u64 {
        let token_linear = || -> u64 {
            let in_cost = (input_tokens as u128 * self.input_per_1m_micro_usd as u128) / 1_000_000;
            let out_cost =
                (output_tokens as u128 * self.output_per_1m_micro_usd as u128) / 1_000_000;
            (in_cost + out_cost) as u64
        };
        let token_block = || -> u64 {
            let bs = self.token_block_size.max(1);
            let in_blocks = input_tokens.div_ceil(bs);
            let out_blocks = output_tokens.div_ceil(bs);
            in_blocks
                .saturating_mul(self.input_per_block_micro_usd)
                .saturating_add(out_blocks.saturating_mul(self.output_per_block_micro_usd))
        };
        let tool_cost = tool_calls.saturating_mul(self.per_tool_call_micro_usd);
        let sandbox_cost = sandbox_secs.saturating_mul(self.per_sandbox_sec_micro_usd);

        match self.strategy {
            ChargingStrategy::Free => 0,
            ChargingStrategy::PerTokenLinear => token_linear(),
            ChargingStrategy::PerTokenBlock => token_block(),
            ChargingStrategy::PerToolCall => tool_cost,
            ChargingStrategy::PerSandboxSecond => sandbox_cost,
            ChargingStrategy::FlatPerRun => self.flat_per_run_micro_usd,
            ChargingStrategy::HybridTokenAndTool => token_linear()
                .saturating_add(token_block())
                .saturating_add(tool_cost)
                .saturating_add(sandbox_cost)
                .saturating_add(self.flat_per_run_micro_usd),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsumerRateFilter {
    pub allowed_strategies: Vec<ChargingStrategy>,
    pub max_input_per_1m_micro_usd: Option<u64>,
    pub max_output_per_1m_micro_usd: Option<u64>,
    pub max_per_tool_call_micro_usd: Option<u64>,
    pub max_per_sandbox_sec_micro_usd: Option<u64>,
    pub max_flat_run_micro_usd: Option<u64>,
}

impl Default for ConsumerRateFilter {
    fn default() -> Self {
        Self {
            allowed_strategies: vec![ChargingStrategy::Free],
            max_input_per_1m_micro_usd: None,
            max_output_per_1m_micro_usd: None,
            max_per_tool_call_micro_usd: None,
            max_per_sandbox_sec_micro_usd: None,
            max_flat_run_micro_usd: None,
        }
    }
}

impl ConsumerRateFilter {
    pub fn matches_rate_card(&self, card: &ProviderRateCard) -> bool {
        if !self.allowed_strategies.contains(&card.strategy) {
            return false;
        }
        if let Some(max_in) = self.max_input_per_1m_micro_usd {
            if card.input_per_1m_micro_usd > max_in {
                return false;
            }
        }
        if let Some(max_out) = self.max_output_per_1m_micro_usd {
            if card.output_per_1m_micro_usd > max_out {
                return false;
            }
        }
        if let Some(max_tool) = self.max_per_tool_call_micro_usd {
            if card.per_tool_call_micro_usd > max_tool {
                return false;
            }
        }
        if let Some(max_sbx) = self.max_per_sandbox_sec_micro_usd {
            if card.per_sandbox_sec_micro_usd > max_sbx {
                return false;
            }
        }
        if let Some(max_flat) = self.max_flat_run_micro_usd {
            if card.flat_per_run_micro_usd > max_flat {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoPayPolicy {
    pub auto_pay_enabled: bool,
    pub require_purchase_agreement: bool,
    pub settle_after_session_end: bool,
    pub allow_free_without_wallet: bool,
    pub max_session_micro_usd: u64,
}

impl Default for AutoPayPolicy {
    fn default() -> Self {
        Self {
            auto_pay_enabled: false,
            require_purchase_agreement: true,
            settle_after_session_end: true,
            allow_free_without_wallet: true,
            max_session_micro_usd: 5_000_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentPreferences {
    pub wallet_connected: bool,
    pub accepted_types: Vec<PaymentType>,
    pub accepted_chains: Vec<SupportedChain>,
    pub accepted_exchanges: Vec<PublicExchange>,
    pub auto_pay: AutoPayPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentMatch {
    pub compatible: bool,
    pub selected_type: Option<PaymentType>,
    pub selected_chain: Option<SupportedChain>,
    pub selected_exchange: Option<PublicExchange>,
    pub reason: String,
}

/// Automatically pairs consumer and provider based on mutually accepted payment types,
/// chains, and public exchanges. Free & InternalCredits work without any connected wallet.
pub fn match_payment_compatibility(
    consumer: &PaymentPreferences,
    provider: &PaymentPreferences,
) -> PaymentMatch {
    for pt in &consumer.accepted_types {
        if !provider.accepted_types.contains(pt) {
            continue;
        }
        match pt {
            PaymentType::Free => {
                if consumer.auto_pay.allow_free_without_wallet || consumer.wallet_connected {
                    return PaymentMatch {
                        compatible: true,
                        selected_type: Some(PaymentType::Free),
                        selected_chain: None,
                        selected_exchange: None,
                        reason: "matched free tier (no wallet required)".into(),
                    };
                }
            }
            PaymentType::InternalCredits => {
                return PaymentMatch {
                    compatible: true,
                    selected_type: Some(PaymentType::InternalCredits),
                    selected_chain: None,
                    selected_exchange: None,
                    reason: "matched internal credits ledger (no wallet required)".into(),
                };
            }
            PaymentType::AutoPaySessionBatch if !consumer.auto_pay.auto_pay_enabled => {
                continue;
            }
            PaymentType::CryptoWallet
            | PaymentType::AutoPaySessionBatch
            | PaymentType::PrepaidEscrow => {
                if !consumer.wallet_connected {
                    continue;
                }
                let chain = consumer
                    .accepted_chains
                    .iter()
                    .copied()
                    .find(|c| provider.accepted_chains.contains(c));
                let exchange = consumer
                    .accepted_exchanges
                    .iter()
                    .copied()
                    .find(|e| provider.accepted_exchanges.contains(e));
                if chain.is_some() || exchange.is_some() {
                    return PaymentMatch {
                        compatible: true,
                        selected_type: Some(*pt),
                        selected_chain: chain,
                        selected_exchange: exchange,
                        reason: "matched crypto payment rail".into(),
                    };
                }
            }
        }
    }
    PaymentMatch {
        compatible: false,
        selected_type: None,
        selected_chain: None,
        selected_exchange: None,
        reason: "no mutually compatible payment type, chain, or exchange".into(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAccumulator {
    pub session_id: String,
    pub purchase_agreed: bool,
    pub accumulated_micro_usd: u64,
    pub settled: bool,
}

impl SessionAccumulator {
    pub fn add_usage(&mut self, micro_usd: u64, policy: &AutoPayPolicy) -> Result<(), String> {
        if self.settled {
            return Err("session already settled".into());
        }
        if policy.require_purchase_agreement && !self.purchase_agreed {
            return Err("purchase agreement required before accruing paid usage".into());
        }
        let next = self.accumulated_micro_usd.saturating_add(micro_usd);
        if next > policy.max_session_micro_usd {
            return Err("session spending cap exceeded".into());
        }
        self.accumulated_micro_usd = next;
        Ok(())
    }

    pub fn settle_session_end(&mut self, policy: &AutoPayPolicy) -> Result<u64, String> {
        if self.settled {
            return Err("session already settled".into());
        }
        if policy.require_purchase_agreement && !self.purchase_agreed {
            return Err("purchase agreement required for settlement".into());
        }
        if !policy.auto_pay_enabled && self.accumulated_micro_usd > 0 {
            return Err("auto-pay is disabled; explicit user approval required to settle".into());
        }
        self.settled = true;
        Ok(self.accumulated_micro_usd)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayoutShare {
    pub recipient_id: String,
    pub weight: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutAllocation {
    pub recipient_id: String,
    pub amount_micro_usd: u64,
}

/// Automatically distributes a settled session total across contributors by weight,
/// assigning any integer division remainder to the first recipient so total is exact.
pub fn distribute_payment(total_micro_usd: u64, shares: &[PayoutShare]) -> Vec<PayoutAllocation> {
    let total_weight: u64 = shares.iter().map(|s| s.weight).sum();
    if total_weight == 0 || shares.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(shares.len());
    let mut distributed: u64 = 0;
    for s in shares {
        let amt = (total_micro_usd as u128 * s.weight as u128 / total_weight as u128) as u64;
        distributed = distributed.saturating_add(amt);
        out.push(PayoutAllocation {
            recipient_id: s.recipient_id.clone(),
            amount_micro_usd: amt,
        });
    }
    let rem = total_micro_usd.saturating_sub(distributed);
    if rem > 0 {
        out[0].amount_micro_usd = out[0].amount_micro_usd.saturating_add(rem);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPassport {
    pub agent_id: String,
    pub owner_pubkey_hex: String,
    pub max_spend_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub allowed_chains: Vec<SupportedChain>,
    pub revoked: bool,
}

impl AgentPassport {
    pub fn can_spend(&self, amount_micro_usd: u64, chain: SupportedChain) -> bool {
        !self.revoked
            && self.allowed_chains.contains(&chain)
            && self.spent_micro_usd.saturating_add(amount_micro_usd) <= self.max_spend_micro_usd
    }

    pub fn charge(
        &mut self,
        amount_micro_usd: u64,
        chain: SupportedChain,
    ) -> Result<String, String> {
        if !self.can_spend(amount_micro_usd, chain) {
            return Err("AgentPassport spending limit or chain policy exceeded".into());
        }
        self.spent_micro_usd = self.spent_micro_usd.saturating_add(amount_micro_usd);
        Ok(format!(
            "x402 chain={chain:?} agent={} micro_usd={amount_micro_usd}",
            self.agent_id
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualReceipt {
    pub receipt_id: String,
    pub mode: LedgerMode,
    pub provider_pubkey_hex: String,
    pub consumer_pubkey_hex: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub credits_delta: i64,
    pub crypto_micro_usd: u64,
    pub chain: Option<SupportedChain>,
    /// Exchange used for conversion/payout, if any (gateway field `exchange`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange: Option<PublicExchange>,
    pub tx_hash: Option<String>,
    pub provider_sig_hex: String,
    pub consumer_sig_hex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalDualLedger {
    pub owner_pubkey_hex: String,
    pub credit_balance: i64,
    pub crypto_earned_micro_usd: u64,
    pub crypto_spent_micro_usd: u64,
    pub receipts: BTreeMap<String, DualReceipt>,
}

/// Domain-separation prefix of the signed receipt bytes; identical to the gateway's
/// `receiptCanonicalPrefix` (P2P-AI-Gateways/Go/internal/gateway/dual_ledger.go).
const RECEIPT_CANONICAL_PREFIX: &str = "NEXUS-DUAL-RECEIPT-v1\0";

/// Serde wire name of a unit enum value ("" when absent), e.g. `SupportedChain::Base` -> "base".
fn wire_name<T: Serialize>(v: Option<&T>) -> String {
    v.and_then(|x| serde_json::to_value(x).ok())
        .and_then(|j| j.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl DualReceipt {
    /// The exact bytes both parties sign: prefix, then every field except the signatures, one
    /// per line, in the gateway's fixed order (receiptCanonical in dual_ledger.go).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let parts = [
            self.receipt_id.clone(),
            wire_name(Some(&self.mode)),
            self.provider_pubkey_hex.to_ascii_lowercase(),
            self.consumer_pubkey_hex.to_ascii_lowercase(),
            self.prompt_tokens.to_string(),
            self.completion_tokens.to_string(),
            self.credits_delta.to_string(),
            self.crypto_micro_usd.to_string(),
            wire_name(self.chain.as_ref()),
            wire_name(self.exchange.as_ref()),
            self.tx_hash.clone().unwrap_or_default(),
        ];
        format!("{RECEIPT_CANONICAL_PREFIX}{}", parts.join("\n")).into_bytes()
    }

    /// Verify both Ed25519 signatures over [`Self::canonical_bytes`].
    ///
    /// Security: before 2026-12-19 a receipt was accepted when the signature fields were merely
    /// non-empty, so anyone could forge earnings or spending (CWE-347). Keys must be two
    /// distinct 32-byte Ed25519 keys; verification uses `ring` (already the crate's verifier).
    pub fn verify(&self) -> Result<(), String> {
        let ok_id = !self.receipt_id.is_empty()
            && self.receipt_id.len() <= 128
            && self
                .receipt_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        if !ok_id {
            return Err("receipt_id must be 1-128 letters, digits, '.', '_', ':' or '-'".into());
        }
        let pk = decode_hex(&self.provider_pubkey_hex).filter(|k| k.len() == 32);
        let ck = decode_hex(&self.consumer_pubkey_hex).filter(|k| k.len() == 32);
        let (Some(pk), Some(ck)) = (pk, ck) else {
            return Err("receipt keys must be 32-byte Ed25519 keys in hex".into());
        };
        if pk == ck {
            return Err("provider and consumer keys must differ".into());
        }
        let ps = decode_hex(&self.provider_sig_hex).filter(|s| s.len() == 64);
        let cs = decode_hex(&self.consumer_sig_hex).filter(|s| s.len() == 64);
        let (Some(ps), Some(cs)) = (ps, cs) else {
            return Err("receipt signatures must be 64-byte Ed25519 signatures in hex".into());
        };
        let msg = self.canonical_bytes();
        let ed = &ring::signature::ED25519;
        ring::signature::UnparsedPublicKey::new(ed, &pk)
            .verify(&msg, &ps)
            .and_then(|_| ring::signature::UnparsedPublicKey::new(ed, &ck).verify(&msg, &cs))
            .map_err(|_| "receipt signatures do not verify".to_string())
    }
}

impl LocalDualLedger {
    /// Record a co-signed receipt in this party's local copy. Refuses a receipt whose
    /// signatures do not verify, and a receipt id already held (replay, CWE-294).
    pub fn record_receipt(&mut self, receipt: DualReceipt) -> Result<(), String> {
        receipt.verify()?;
        if self.receipts.contains_key(&receipt.receipt_id) {
            return Err("receipt already recorded".into());
        }
        if receipt.provider_pubkey_hex == self.owner_pubkey_hex {
            self.credit_balance = self.credit_balance.saturating_add(receipt.credits_delta);
            self.crypto_earned_micro_usd = self
                .crypto_earned_micro_usd
                .saturating_add(receipt.crypto_micro_usd);
        } else if receipt.consumer_pubkey_hex == self.owner_pubkey_hex {
            self.credit_balance = self.credit_balance.saturating_sub(receipt.credits_delta);
            self.crypto_spent_micro_usd = self
                .crypto_spent_micro_usd
                .saturating_add(receipt.crypto_micro_usd);
        }
        self.receipts.insert(receipt.receipt_id.clone(), receipt);
        Ok(())
    }
}

/// Bounded in-memory index over co-signed receipts (`P2P-NEXT-PAY-03`): lookup by receipt id, by
/// settlement transaction or by chain. The oldest receipt leaves first.
///
/// Security: only receipts whose two signatures verify are indexed (`CWE-347`), an id is taken once
/// (`CWE-294`), and the size is capped (`CWE-770`).
#[derive(Debug, Clone)]
pub struct ReceiptIndexCache {
    max_entries: usize,
    order: VecDeque<String>,
    by_id: HashMap<String, DualReceipt>,
    by_tx_hash: HashMap<(SupportedChain, String), String>,
    by_chain: BTreeMap<SupportedChain, Vec<String>>,
}

impl ReceiptIndexCache {
    /// Creates an index for at most `max_entries` receipts (clamped to 1..=50,000).
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, 50_000),
            order: VecDeque::new(),
            by_id: HashMap::new(),
            by_tx_hash: HashMap::new(),
            by_chain: BTreeMap::new(),
        }
    }

    /// Adds a receipt. Fails without any change when a signature does not verify or the id is known.
    pub fn insert(&mut self, receipt: DualReceipt) -> Result<(), String> {
        // SECURITY: same check as LocalDualLedger::record_receipt; a lookup never returns a forgery.
        receipt.verify()?;
        let id = receipt.receipt_id.clone();
        if self.by_id.contains_key(&id) {
            return Err("receipt already recorded".into());
        }
        if self.order.len() >= self.max_entries {
            self.evict_oldest();
        }
        if let Some(chain) = receipt.chain {
            self.by_chain.entry(chain).or_default().push(id.clone());
            if let Some(tx) = receipt.tx_hash.as_ref().filter(|t| !t.is_empty()) {
                self.by_tx_hash.insert((chain, tx.clone()), id.clone());
            }
        }
        self.order.push_back(id.clone());
        self.by_id.insert(id, receipt);
        Ok(())
    }

    /// Removes the oldest receipt from every index.
    fn evict_oldest(&mut self) {
        let Some(id) = self.order.pop_front() else {
            return;
        };
        let Some(old) = self.by_id.remove(&id) else {
            return;
        };
        let Some(chain) = old.chain else { return };
        if let Some(ids) = self.by_chain.get_mut(&chain) {
            ids.retain(|x| x != &id);
        }
        if let Some(tx) = old.tx_hash {
            // One settlement can cover several receipts, so a newer one may own this entry by now.
            let key = (chain, tx);
            if self.by_tx_hash.get(&key) == Some(&id) {
                self.by_tx_hash.remove(&key);
            }
        }
    }

    pub fn get_by_id(&self, receipt_id: &str) -> Option<&DualReceipt> {
        self.by_id.get(receipt_id)
    }

    pub fn get_by_tx_hash(&self, chain: SupportedChain, tx_hash: &str) -> Option<&DualReceipt> {
        self.by_tx_hash
            .get(&(chain, tx_hash.to_string()))
            .and_then(|id| self.by_id.get(id))
    }

    pub fn list_by_chain(&self, chain: SupportedChain) -> Vec<&DualReceipt> {
        self.by_chain
            .get(&chain)
            .map(|ids| ids.iter().filter_map(|id| self.by_id.get(id)).collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_12_plus_chains_and_12_public_exchanges() {
        assert!(supported_chains().len() >= 12);
        assert_eq!(supported_exchanges().len(), 12);
    }

    #[test]
    fn free_tier_pairs_without_wallet_and_autopay_respects_toggle() {
        let consumer_no_wallet = PaymentPreferences {
            wallet_connected: false,
            accepted_types: vec![PaymentType::Free, PaymentType::CryptoWallet],
            accepted_chains: vec![SupportedChain::Base],
            accepted_exchanges: vec![PublicExchange::Coinbase],
            auto_pay: AutoPayPolicy::default(),
        };
        let provider_free_and_crypto = PaymentPreferences {
            wallet_connected: true,
            accepted_types: vec![PaymentType::Free, PaymentType::CryptoWallet],
            accepted_chains: vec![SupportedChain::Base],
            accepted_exchanges: vec![PublicExchange::Coinbase],
            auto_pay: AutoPayPolicy::default(),
        };
        let m = match_payment_compatibility(&consumer_no_wallet, &provider_free_and_crypto);
        assert!(m.compatible);
        assert_eq!(m.selected_type, Some(PaymentType::Free));

        let consumer_autopay_off = PaymentPreferences {
            wallet_connected: true,
            accepted_types: vec![PaymentType::AutoPaySessionBatch],
            accepted_chains: vec![SupportedChain::Base],
            accepted_exchanges: vec![],
            auto_pay: AutoPayPolicy {
                auto_pay_enabled: false,
                ..Default::default()
            },
        };
        let m2 = match_payment_compatibility(&consumer_autopay_off, &provider_free_and_crypto);
        assert!(!m2.compatible);
    }

    #[test]
    fn post_session_batch_settlement_and_distribution() {
        let mut policy = AutoPayPolicy::default();
        let mut sess = SessionAccumulator {
            session_id: "s1".into(),
            purchase_agreed: false,
            accumulated_micro_usd: 0,
            settled: false,
        };
        assert!(sess.add_usage(100, &policy).is_err());
        sess.purchase_agreed = true;
        sess.add_usage(400, &policy).unwrap();
        sess.add_usage(600, &policy).unwrap();
        assert!(sess.settle_session_end(&policy).is_err());
        policy.auto_pay_enabled = true;
        let total = sess.settle_session_end(&policy).unwrap();
        assert_eq!(total, 1_000);

        let allocs = distribute_payment(
            total,
            &[
                PayoutShare {
                    recipient_id: "top_model".into(),
                    weight: 63,
                },
                PayoutShare {
                    recipient_id: "small_model".into(),
                    weight: 21,
                },
                PayoutShare {
                    recipient_id: "tools_node".into(),
                    weight: 16,
                },
            ],
        );
        assert_eq!(
            allocs.iter().map(|a| a.amount_micro_usd).sum::<u64>(),
            1_000
        );
        assert_eq!(allocs[0].amount_micro_usd, 630);
    }

    #[test]
    fn provider_rate_cards_and_consumer_range_filters() {
        let block_card = ProviderRateCard {
            strategy: ChargingStrategy::PerTokenBlock,
            token_block_size: 1_000,
            input_per_block_micro_usd: 500,
            output_per_block_micro_usd: 1_000,
            ..Default::default()
        };
        // 1500 input -> 2 blocks (1000), 500 output -> 1 block (1000) => 2000 micro_usd
        assert_eq!(block_card.compute_charge_micro_usd(1_500, 500, 0, 0), 2_000);

        let sandbox_tool_card = ProviderRateCard {
            strategy: ChargingStrategy::PerToolCall,
            per_tool_call_micro_usd: 250,
            ..Default::default()
        };
        assert_eq!(
            sandbox_tool_card.compute_charge_micro_usd(0, 0, 4, 10),
            1_000
        );

        let filter = ConsumerRateFilter {
            allowed_strategies: vec![ChargingStrategy::Free, ChargingStrategy::PerToolCall],
            max_per_tool_call_micro_usd: Some(300),
            ..Default::default()
        };
        assert!(filter.matches_rate_card(&sandbox_tool_card));
        assert!(!filter.matches_rate_card(&block_card));
        assert!(filter.matches_rate_card(&ProviderRateCard::default()));
    }

    #[test]
    fn dual_receipt_verifies_shared_gateway_vector_and_refuses_forgery() {
        // Same file the gateway test signs (TestDualReceiptSharedVector): proves both languages
        // build identical canonical bytes and wire names.
        let raw = include_str!(
            "../../../P2P-AI-Gateways/Go/internal/gateway/testdata/dual-receipt-vector.json"
        );
        let r: DualReceipt = serde_json::from_str(raw).expect("vector parses");
        assert_eq!(r.chain, Some(SupportedChain::ZkSyncEra));
        assert_eq!(r.exchange, Some(PublicExchange::KuCoin));
        r.verify().expect("gateway-signed vector verifies");

        let mut ledger = LocalDualLedger {
            owner_pubkey_hex: r.consumer_pubkey_hex.clone(),
            ..Default::default()
        };
        ledger.record_receipt(r.clone()).expect("recorded");
        assert_eq!(ledger.crypto_spent_micro_usd, 42);
        assert!(ledger.record_receipt(r.clone()).is_err(), "replay refused");

        let mut tampered = r.clone();
        tampered.receipt_id = "vec-2".into();
        tampered.crypto_micro_usd = 1;
        assert!(tampered.verify().is_err(), "changed amount refused");
        let mut swapped = r.clone();
        swapped.consumer_sig_hex = r.provider_sig_hex.clone();
        assert!(
            swapped.verify().is_err(),
            "provider sig as consumer sig refused"
        );
        let mut nonhex = r.clone();
        nonhex.provider_sig_hex = "x".repeat(128);
        assert!(nonhex.verify().is_err(), "non-hex signature refused");
        let mut fake = r;
        fake.provider_sig_hex = "aa".into();
        assert!(LocalDualLedger::default().record_receipt(fake).is_err());
    }

    #[test]
    fn receipt_index_cache_verifies_evicts_and_resolves_by_id_chain_and_tx() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // Fixed test-only seeds; real keys never live in the source.
        let provider = Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
        let consumer = Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).unwrap();
        let mk = |id: &str, chain: SupportedChain, tx: &str| {
            let raw = include_str!(
                "../../../P2P-AI-Gateways/Go/internal/gateway/testdata/dual-receipt-vector.json"
            );
            let mut r: DualReceipt = serde_json::from_str(raw).expect("vector parses");
            r.receipt_id = id.into();
            r.provider_pubkey_hex = hex(provider.public_key().as_ref());
            r.consumer_pubkey_hex = hex(consumer.public_key().as_ref());
            r.chain = Some(chain);
            r.tx_hash = Some(tx.into());
            let msg = r.canonical_bytes();
            r.provider_sig_hex = hex(provider.sign(&msg).as_ref());
            r.consumer_sig_hex = hex(consumer.sign(&msg).as_ref());
            r
        };
        let mut cache = ReceiptIndexCache::new(2);
        assert!(cache.is_empty());
        cache.insert(mk("r1", SupportedChain::Base, "0x1")).unwrap();
        cache
            .insert(mk("r2", SupportedChain::Solana, "sol2"))
            .unwrap();
        assert_eq!(cache.len(), 2);
        let by_tx = cache.get_by_tx_hash(SupportedChain::Base, "0x1").unwrap();
        assert_eq!(by_tx.receipt_id, "r1");

        // A forged or repeated receipt changes nothing.
        let mut forged = mk("r9", SupportedChain::Base, "0x9");
        forged.crypto_micro_usd += 1;
        assert!(cache.insert(forged).is_err(), "changed amount refused");
        let replay = mk("r2", SupportedChain::Base, "0x2");
        assert!(cache.insert(replay).is_err(), "known id refused");
        assert_eq!(cache.len(), 2);

        // r3 pushes out r1, the oldest (bounded, CWE-400).
        cache
            .insert(mk("r3", SupportedChain::Solana, "sol2"))
            .unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.get_by_id("r1").is_none());
        assert!(cache.get_by_tx_hash(SupportedChain::Base, "0x1").is_none());
        assert_eq!(cache.list_by_chain(SupportedChain::Solana).len(), 2);

        // r2 and r3 share one settlement: evicting r2 keeps the entry that points to r3.
        cache.insert(mk("r4", SupportedChain::Base, "0x4")).unwrap();
        let shared = cache.get_by_tx_hash(SupportedChain::Solana, "sol2");
        assert_eq!(shared.unwrap().receipt_id, "r3");
    }
}
