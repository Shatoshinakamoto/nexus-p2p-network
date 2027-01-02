//! payments -- the desktop app's "Payment receipts" page (row P2P-NEXT-PAY-04; docs/features/payment-receipts.md).
//!
//! Purpose: one read-only view of the signed usage receipts this setup's gateway holds (credits and crypto amounts),
//! so that a person can see what was recorded and check it. Nothing here pays or charges: on-chain settlement is off.
//!
//! | Call | Source |
//! |---|---|
//! | [`payments`] | `GET /v1/p2p/ledger/dual` (the list needs the admin key) |
//!
//! Inputs and trust boundaries: the gateway's answer; receipts were written by other people. Each receipt is checked
//! again here with [`DualReceipt::verify`] (both Ed25519 signatures), so a gateway cannot show a changed amount as
//! checked (CWE-347). A receipt that does not parse or verify is counted and left out. Text is cut to a bounded
//! length with control characters removed, and the list is capped, before the webview renders it as React text
//! (CWE-20, CWE-79, CWE-400). Sums saturate (CWE-190).
//! Security: the call goes through [`Admin`], so the admin key stays in Rust and the TLS rules of `admin.rs` apply
//! (CWE-522, NIST SC-8). A wrong answer fails closed with one plain message (CWE-209).
//! Dependencies: serde, serde_json and this crate's `crypto_ledger` (receipt check with `ring`).

use crate::admin::{Admin, AdminError};
use crate::crypto_ledger::{DualReceipt, LedgerMode};
use crate::observe::{clean, older};
use serde::Serialize;
use serde_json::Value;

/// Most receipts passed to the page (the gateway keeps 2000). SECURITY: bounds memory and the table (CWE-400).
pub const MAX_ROWS: usize = 500;

/// One receipt whose two signatures hold.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReceiptRow {
    pub receipt_id: String,
    /// "internal_credits" or "crypto_payment", as the gateway writes it.
    pub mode: String,
    /// First 16 hex characters of each key: enough to tell people apart on a screen.
    pub provider: String,
    pub consumer: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub credits_delta: i64,
    pub crypto_micro_usd: u64,
    pub chain: String,
    pub tx_hash: String,
}

/// Everything the page shows.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Payments {
    /// Newest first, at most [`MAX_ROWS`].
    pub receipts: Vec<ReceiptRow>,
    /// Receipts left out because they could not be read or a signature does not hold.
    pub refused: u64,
    /// How many the gateway says it holds.
    pub held: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub credits: i64,
    pub crypto_micro_usd: u64,
    pub chains: u64,
}

/// The wire name of a ledger mode.
fn mode_name(m: &LedgerMode) -> String {
    serde_json::to_value(m)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Builds the page from the gateway's answer. Fails closed when it is not the expected JSON or lacks the list (which
/// the gateway gives to an admin key only).
pub fn parse_payments(body: &str) -> Result<Payments, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    // A gateway with no receipt yet sends null.
    let list = match v.get("receipts") {
        Some(Value::Array(a)) => a.as_slice(),
        Some(Value::Null) => &[],
        _ => return Err(AdminError::Answer),
    };
    let count = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let mut p = Payments {
        held: count("receipt_count"),
        chains: v
            .get("supported_chains")
            .and_then(Value::as_array)
            .map_or(0, |a| a.len() as u64),
        ..Payments::default()
    };
    for x in list.iter().rev().take(MAX_ROWS) {
        let Some(r) = serde_json::from_value::<DualReceipt>(x.clone())
            .ok()
            .filter(|r| r.verify().is_ok())
        else {
            p.refused += 1;
            continue;
        };
        p.prompt_tokens = p.prompt_tokens.saturating_add(r.prompt_tokens);
        p.completion_tokens = p.completion_tokens.saturating_add(r.completion_tokens);
        p.credits = p.credits.saturating_add(r.credits_delta);
        p.crypto_micro_usd = p.crypto_micro_usd.saturating_add(r.crypto_micro_usd);
        p.receipts.push(ReceiptRow {
            mode: mode_name(&r.mode),
            provider: clean(&r.provider_pubkey_hex, 16),
            consumer: clean(&r.consumer_pubkey_hex, 16),
            prompt_tokens: r.prompt_tokens,
            completion_tokens: r.completion_tokens,
            credits_delta: r.credits_delta,
            crypto_micro_usd: r.crypto_micro_usd,
            chain: x
                .get("chain")
                .and_then(Value::as_str)
                .map(|c| clean(c, 32))
                .unwrap_or_default(),
            tx_hash: clean(r.tx_hash.as_deref().unwrap_or(""), 80),
            receipt_id: clean(&r.receipt_id, 128),
        });
    }
    Ok(p)
}

/// Reads the page from this setup's gateway (one admin GET, read-only).
pub fn payments(a: &Admin) -> Result<Payments, AdminError> {
    let body = a.send("GET", "/v1/p2p/ledger/dual", None).map_err(older)?;
    parse_payments(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A receipt signed by two keys made for the test.
    fn signed(id: &str, amount: u64) -> Value {
        let rng = ring::rand::SystemRandom::new();
        let key = || {
            let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
        };
        let (p, c) = (key(), key());
        let mut r: DualReceipt = serde_json::from_value(serde_json::json!({
            "receipt_id": id, "mode": "internal_credits",
            "provider_pubkey_hex": hex(p.public_key().as_ref()), "consumer_pubkey_hex": hex(c.public_key().as_ref()),
            "prompt_tokens": 10, "completion_tokens": 20, "credits_delta": 3, "crypto_micro_usd": amount,
            "tx_hash": null, "chain": null, "provider_sig_hex": "", "consumer_sig_hex": ""
        }))
        .unwrap();
        let msg = r.canonical_bytes();
        r.provider_sig_hex = hex(p.sign(&msg).as_ref());
        r.consumer_sig_hex = hex(c.sign(&msg).as_ref());
        serde_json::to_value(r).unwrap()
    }

    #[test]
    fn only_receipts_whose_signatures_hold_are_shown_and_summed() {
        let mut changed = signed("r2", 5);
        changed["crypto_micro_usd"] = 5_000_000.into();
        let body = serde_json::json!({"receipts": [signed("r1", 7), changed, {"receipt_id": "r3"}], "receipt_count": 3,
            "supported_chains": ["base"]});
        let p = parse_payments(&body.to_string()).unwrap();
        assert_eq!(p.receipts.len(), 1);
        assert_eq!((p.refused, p.held, p.chains), (2, 3, 1));
        assert_eq!(
            (p.crypto_micro_usd, p.credits, p.completion_tokens),
            (7, 3, 20)
        );
        assert_eq!(p.receipts[0].mode, "internal_credits");
        assert_eq!(p.receipts[0].provider.len(), 16);
    }

    #[test]
    fn an_answer_without_the_list_fails_closed_and_an_empty_one_is_empty() {
        assert_eq!(parse_payments("no"), Err(AdminError::Answer));
        assert_eq!(
            parse_payments(r#"{"receipt_count":1}"#),
            Err(AdminError::Answer)
        );
        let p = parse_payments(r#"{"receipts":null,"receipt_count":0}"#).unwrap();
        assert!(p.receipts.is_empty());
    }
}
