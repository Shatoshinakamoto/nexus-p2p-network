//! ZettaBlock / Kite AI-inspired Dual-Ledger & Multi-Chain Crypto Payment Engine
//! (`P2P-NEXT-PAY-*`). Preserves the original internal credit ledger ("credits, no
//! money", dual-copy provider + consumer ledger) while adding opt-in Agent
//! Passports, x402 payment headers, and 12+ chain crypto settlement receipts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerMode {
    InternalCredits,
    CryptoSettlement,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

    pub fn charge(&mut self, amount_micro_usd: u64, chain: SupportedChain) -> Result<String, String> {
        if !self.can_spend(amount_micro_usd, chain) {
            return Err("AgentPassport spending limit or chain policy exceeded".into());
        }
        self.spent_micro_usd = self.spent_micro_usd.saturating_add(amount_micro_usd);
        Ok(format!("x402 chain={chain:?} agent={} micro_usd={amount_micro_usd}", self.agent_id))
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

impl LocalDualLedger {
    pub fn record_receipt(&mut self, receipt: DualReceipt) -> Result<(), String> {
        if receipt.provider_sig_hex.is_empty() || receipt.consumer_sig_hex.is_empty() {
            return Err("dual receipt requires both provider and consumer signatures".into());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_at_least_12_chains_and_enforces_passport_cap() {
        assert!(supported_chains().len() >= 12);
        let mut passport = AgentPassport {
            agent_id: "agent-1".into(),
            owner_pubkey_hex: "aa".repeat(32),
            max_spend_micro_usd: 1_000,
            spent_micro_usd: 0,
            allowed_chains: vec![SupportedChain::Base, SupportedChain::KiteL1],
            revoked: false,
        };
        assert!(passport.charge(600, SupportedChain::Base).is_ok());
        assert!(passport.charge(500, SupportedChain::Base).is_err());
        assert!(passport.charge(100, SupportedChain::Ethereum).is_err());
    }

    #[test]
    fn dual_ledger_tracks_both_credits_and_crypto() {
        let mut provider_ledger = LocalDualLedger {
            owner_pubkey_hex: "prov".into(),
            ..Default::default()
        };
        let r = DualReceipt {
            receipt_id: "rcpt-1".into(),
            mode: LedgerMode::Hybrid,
            provider_pubkey_hex: "prov".into(),
            consumer_pubkey_hex: "cons".into(),
            prompt_tokens: 100,
            completion_tokens: 50,
            credits_delta: 150,
            crypto_micro_usd: 250,
            chain: Some(SupportedChain::KiteL1),
            tx_hash: Some("0xabc".into()),
            provider_sig_hex: "sigp".into(),
            consumer_sig_hex: "sigc".into(),
        };
        provider_ledger.record_receipt(r).unwrap();
        assert_eq!(provider_ledger.credit_balance, 150);
        assert_eq!(provider_ledger.crypto_earned_micro_usd, 250);
    }
}
