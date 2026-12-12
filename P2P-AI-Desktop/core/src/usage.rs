//! usage -- the desktop app's Usage page (B4 of the tool-triage plan, 2026-12-12; docs/features/usage-page.md).
//!
//! Purpose: one read-only view of how much this gateway is used and how much the network saved: this month's input
//! and output tokens over every key, a year of daily totals for the activity heatmap, the week's top models, and
//! the tokens-saved ledger (NEXUS packing as the nodes reported it, and tool output the gateway's reducers kept out
//! of agent runs). Tokens only, never money: the network has no prices, so the page shows no cost.
//!
//! | Call | Source |
//! |---|---|
//! | [`usage`] | `GET /v1/admin/usage/summary?days=365` and `GET /v1/admin/usage/history?hours=168` |
//!
//! Inputs and trust boundaries: the gateway's answers. Key ids and model names in them are other people's text, so
//! every string is cut to a bounded length with control characters removed, every number must be finite and not
//! negative, and every list is capped before it reaches the webview, which renders them as React text only (CWE-20,
//! CWE-79, CWE-117, CWE-400).
//! Security: the calls go through [`Admin`], so the admin key stays in Rust and the TLS rules of `admin.rs` apply
//! (CWE-522, NIST SC-8). An answer that is not the expected JSON fails closed with one plain message (CWE-209); a
//! gateway older than the summary route gets "update the gateway" rather than a confusing error.
//! Dependencies: serde and serde_json only (already in the crate).

use crate::admin::{Admin, AdminError};
use crate::observe::{clean, older, KeyUse, ModelUse};
use serde::Serialize;
use serde_json::Value;

/// Most daily rows passed on (the gateway keeps 366). SECURITY: bounds memory and the heatmap (CWE-400).
pub const MAX_DAYS: usize = 366;
/// Most rows in a top list (the gateway sends ten).
const MAX_TOP: usize = 10;

/// A number from the gateway: finite and not negative, else 0 (a damaged answer cannot show a negative count).
fn n(v: &Value, k: &str) -> f64 {
    v.get(k)
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite() && *x >= 0.0)
        .unwrap_or(0.0)
}

/// A string from the gateway, cleaned and cut.
fn st(v: &Value, k: &str, max: usize) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .map(|x| clean(x, max))
        .unwrap_or_default()
}

/// One UTC day of gateway-wide use.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UsageDay {
    /// Start of the UTC day, Unix seconds.
    pub start: i64,
    pub tokens: f64,
    pub requests: f64,
}

/// This month's use over every key.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MonthTotals {
    /// "YYYY-MM" (UTC).
    pub period: String,
    /// Input (prompt) tokens.
    pub prompt_tokens: f64,
    /// Output (completion) tokens.
    pub completion_tokens: f64,
    pub requests: f64,
    /// Keys that sent anything this month.
    pub keys_used: f64,
}

/// One key in the tokens-saved ledger.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SavedKey {
    pub key_id: String,
    pub nexus_tokens_saved: f64,
    /// An estimate: bytes removed divided by four.
    pub tool_output_tokens_saved_est: f64,
    pub tokens_saved: f64,
}

/// The tokens-saved ledger of this month.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Saved {
    pub period: String,
    /// What NEXUS nodes reported saving by packing prompts, and the prompt size before packing.
    pub nexus_tokens_saved: f64,
    pub nexus_tokens_original: f64,
    /// Tool output the gateway's reducers kept out of agent runs, in bytes and as a token estimate.
    pub tool_output_bytes_saved: f64,
    pub tool_output_tokens_saved_est: f64,
    pub tokens_saved: f64,
    pub top_keys: Vec<SavedKey>,
    /// True: this gateway replica's memory since it started (the ledger is not stored).
    pub replica_only: bool,
}

/// Everything the Usage page shows.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Usage {
    pub month: MonthTotals,
    /// None: the network does not measure cached prompt tokens yet (shown as "not measured", never as 0).
    pub cached_prompt_tokens: Option<f64>,
    /// Oldest first, empty days included.
    pub days: Vec<UsageDay>,
    /// True when the daily totals are this replica's own (the gateway uses shared state).
    pub days_replica_only: bool,
    pub saved: Saved,
    /// The last 7 days' heaviest models and keys (from the hourly history).
    pub week_models: Vec<ModelUse>,
    pub week_keys: Vec<KeyUse>,
}

/// Builds the page from the summary and the week's hourly history. Fails closed when either is not the expected JSON
/// or the summary lacks its month and ledger.
pub fn parse_usage(summary: &str, week: &str) -> Result<Usage, AdminError> {
    let su: Value = serde_json::from_str(summary).map_err(|_| AdminError::Answer)?;
    let wk: Value = serde_json::from_str(week).map_err(|_| AdminError::Answer)?;
    let m = su
        .get("month")
        .filter(|v| v.is_object())
        .ok_or(AdminError::Answer)?;
    let sv = su
        .get("saved")
        .filter(|v| v.is_object())
        .ok_or(AdminError::Answer)?;
    let days = su
        .get("days")
        .and_then(Value::as_array)
        .ok_or(AdminError::Answer)?
        .iter()
        .rev() // keep the newest MAX_DAYS when a gateway sends more
        .take(MAX_DAYS)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|d| UsageDay {
            start: d.get("start").and_then(Value::as_i64).unwrap_or(0),
            tokens: n(d, "tokens"),
            requests: n(d, "requests"),
        })
        .collect();
    let top_keys = sv
        .get("top_keys")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_TOP)
                .map(|k| SavedKey {
                    key_id: st(k, "key_id", 64),
                    nexus_tokens_saved: n(k, "nexus_tokens_saved"),
                    tool_output_tokens_saved_est: n(k, "tool_output_tokens_saved_est"),
                    tokens_saved: n(k, "tokens_saved"),
                })
                .collect()
        })
        .unwrap_or_default();
    let week_models = wk
        .get("top_models")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_TOP)
                .map(|x| ModelUse {
                    model: st(x, "model", 120),
                    tokens: n(x, "tokens"),
                })
                .collect()
        })
        .unwrap_or_default();
    let week_keys = wk
        .get("top_keys")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_TOP)
                .map(|x| KeyUse {
                    key_id: st(x, "key_id", 64),
                    tokens: n(x, "tokens"),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Usage {
        month: MonthTotals {
            period: st(m, "period", 7),
            prompt_tokens: n(m, "prompt_tokens"),
            completion_tokens: n(m, "completion_tokens"),
            requests: n(m, "requests"),
            keys_used: n(m, "keys_used"),
        },
        cached_prompt_tokens: su
            .get("cached_prompt_tokens")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite() && *x >= 0.0),
        days,
        days_replica_only: su
            .get("days_replica_only")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        saved: Saved {
            period: st(sv, "period", 7),
            nexus_tokens_saved: n(sv, "nexus_tokens_saved"),
            nexus_tokens_original: n(sv, "nexus_tokens_original"),
            tool_output_bytes_saved: n(sv, "tool_output_bytes_saved"),
            tool_output_tokens_saved_est: n(sv, "tool_output_tokens_saved_est"),
            tokens_saved: n(sv, "tokens_saved"),
            top_keys,
            replica_only: sv
                .get("replica_only")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        },
        week_models,
        week_keys,
    })
}

/// Reads the Usage page from this setup's gateway (two admin GETs, read-only).
pub fn usage(a: &Admin) -> Result<Usage, AdminError> {
    let su = a
        .send("GET", "/v1/admin/usage/summary?days=365", None)
        .map_err(older)?;
    let wk = a
        .send("GET", "/v1/admin/usage/history?hours=168", None)
        .map_err(older)?;
    parse_usage(&su, &wk)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK: &str = r#"{"bucket_s":3600,"buckets":[],"top_keys":[{"key_id":"k1","tokens":30}],"top_models":[{"model":"qwen2.5:3b","tokens":30}],"replica_only":true}"#;

    #[test]
    fn usage_reads_the_summary() {
        let su = r#"{"month":{"period":"2026-12","prompt_tokens":100,"completion_tokens":40,"total_tokens":140,"requests":3,"keys_used":2},
            "cached_prompt_tokens":null,"bucket_s":86400,
            "days":[{"start":1765497600,"tokens":5,"requests":1},{"start":1765584000,"tokens":9,"requests":2}],
            "days_replica_only":false,
            "saved":{"period":"2026-12","nexus_tokens_saved":50,"nexus_tokens_original":200,"tool_output_bytes_saved":4001,
              "tool_output_tokens_saved_est":1001,"tokens_saved":1051,"top_keys":[{"key_id":"k1","nexus_tokens_saved":50,
              "tool_output_tokens_saved_est":1001,"tokens_saved":1051}],"replica_only":true}}"#;
        let u = parse_usage(su, WEEK).unwrap();
        assert_eq!(u.month.prompt_tokens, 100.0);
        assert_eq!(u.month.keys_used, 2.0);
        assert_eq!(u.cached_prompt_tokens, None, "null stays not measured");
        assert_eq!(u.days.len(), 2);
        assert_eq!(u.days[1].tokens, 9.0);
        assert_eq!(u.saved.tokens_saved, 1051.0);
        assert_eq!(u.saved.top_keys[0].key_id, "k1");
        assert!(u.saved.replica_only);
        assert_eq!(u.week_models[0].model, "qwen2.5:3b");
        assert_eq!(u.week_keys[0].tokens, 30.0);
    }

    #[test]
    fn usage_is_bounded_and_cleans_text() {
        let days: Vec<String> = (0..400)
            .map(|i| format!("{{\"start\":{},\"tokens\":{i},\"requests\":1}}", i * 86400))
            .collect();
        let keys: Vec<String> = (0..30)
            .map(|i| {
                format!(
                    "{{\"key_id\":\"k{i}\\u0007{}\",\"tokens_saved\":1}}",
                    "x".repeat(200)
                )
            })
            .collect();
        let su = format!(
            "{{\"month\":{{\"period\":\"2026-12-evil\",\"prompt_tokens\":-5,\"completion_tokens\":\"lots\"}},\"days\":[{}],\"saved\":{{\"top_keys\":[{}]}}}}",
            days.join(","),
            keys.join(",")
        );
        let u = parse_usage(&su, WEEK).unwrap();
        assert_eq!(u.days.len(), MAX_DAYS);
        assert_eq!(
            u.days.last().unwrap().tokens,
            399.0,
            "the newest days are kept"
        );
        assert_eq!(u.saved.top_keys.len(), MAX_TOP);
        assert!(u.saved.top_keys[0].key_id.len() <= 64);
        assert!(!u.saved.top_keys[0].key_id.contains('\u{7}'));
        assert_eq!(u.month.period, "2026-12");
        assert_eq!(u.month.prompt_tokens, 0.0, "negative becomes 0");
        assert_eq!(u.month.completion_tokens, 0.0, "not a number becomes 0");
        assert!(u.saved.replica_only, "a missing flag says replica only");
    }

    #[test]
    fn usage_fails_closed() {
        assert!(matches!(
            parse_usage("not json", WEEK),
            Err(AdminError::Answer)
        ));
        assert!(matches!(
            parse_usage(r#"{"days":[],"saved":{}}"#, WEEK),
            Err(AdminError::Answer)
        ));
        assert!(matches!(
            parse_usage(r#"{"month":{},"days":[]}"#, WEEK),
            Err(AdminError::Answer)
        ));
        assert!(matches!(
            parse_usage(r#"{"month":{},"saved":{}}"#, WEEK),
            Err(AdminError::Answer)
        ));
        assert!(matches!(
            parse_usage(r#"{"month":{},"saved":{},"days":[]}"#, "["),
            Err(AdminError::Answer)
        ));
    }
}
