//! Loop Engineering, Ralph-Loop & LoopTroop orchestration for `P2P-AI-Desktop`
//! (`P2P-NEXT-LOOP-*`). Supports both free dev orchestrations (no wallet
//! required) and paid/rate-filtered dev orchestrations across token & tool/sandbox nodes.
//!
//! Security & reliability controls:
//! - Enforces isolated git worktrees (rejects `main`) and strict Maker != Checker peer
//!   separation (`NIST AC-3`, `AC-6`).
//! - Caps fresh-context `STATE.md` and failing-test tails (`CWE-400`) to avoid context rot
//!   without unbounded payload growth.
//! - Enforces saturating `loop-cost` iteration, token, and micro-USD budgets (`CWE-190`, `CWE-770`)
//!   and explicit Kanban human approval before completion.

use crate::crypto_ledger::{ConsumerRateFilter, PaymentType, ProviderRateCard};
use serde::{Deserialize, Serialize};

pub const MAX_STATE_MD_EXCERPT_BYTES: usize = 8192;
pub const MAX_FAILURE_TAIL_BYTES: usize = 4096;

/// First `max_bytes` of `s`, cut on a character boundary.
fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    s[..idx].to_string()
}

/// Last `max_bytes` of `s`, cut on a character boundary: the end of a test log holds the failure.
fn tail_utf8(s: &str, max_bytes: usize) -> String {
    let mut idx = s.len().saturating_sub(max_bytes);
    while !s.is_char_boundary(idx) {
        idx += 1;
    }
    s[idx..].to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopStage {
    CouncilPlan,
    MakerExecute,
    CheckerVerify,
    KanbanReview,
    Completed,
    BudgetExhausted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopBudget {
    pub max_iterations: u32,
    pub max_tokens: u64,
    pub max_crypto_micro_usd: u64,
    pub used_iterations: u32,
    pub used_tokens: u64,
    pub used_crypto_micro_usd: u64,
}

impl Default for LoopBudget {
    fn default() -> Self {
        Self {
            max_iterations: 10,
            max_tokens: 200_000,
            max_crypto_micro_usd: 5_000_000,
            used_iterations: 0,
            used_tokens: 0,
            used_crypto_micro_usd: 0,
        }
    }
}

impl LoopBudget {
    /// Record one loop iteration against iteration, token, and micro-USD caps.
    ///
    /// Returns `Ok(true)` when the iteration fits within budget, or `Ok(false)` when any cap
    /// is exceeded (fail-closed; `CWE-190` saturating arithmetic, `CWE-770` bounded loops).
    pub fn record_iteration(&mut self, tokens: u64, crypto_micro_usd: u64) -> Result<bool, String> {
        if self.max_iterations == 0 {
            return Err("max_iterations must be positive".into());
        }
        let next_iter = self.used_iterations.saturating_add(1);
        let next_tokens = self.used_tokens.saturating_add(tokens);
        let next_usd = self.used_crypto_micro_usd.saturating_add(crypto_micro_usd);
        if next_iter > self.max_iterations
            || next_tokens > self.max_tokens
            || next_usd > self.max_crypto_micro_usd
        {
            return Ok(false);
        }
        self.used_iterations = next_iter;
        self.used_tokens = next_tokens;
        self.used_crypto_micro_usd = next_usd;
        Ok(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RalphIterationEnvelope {
    pub task_id: String,
    pub iteration: u32,
    pub worktree_branch: String,
    pub state_md_excerpt: String,
    pub failing_test_tail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopTask {
    pub id: String,
    pub goal: String,
    pub worktree_branch: String,
    pub stage: LoopStage,
    pub maker_peer_id: String,
    pub checker_peer_id: String,
    pub budget: LoopBudget,
    pub payment_type: PaymentType,
    pub rate_card: Option<ProviderRateCard>,
    pub rate_filter: Option<ConsumerRateFilter>,
    pub human_approved: bool,
}

impl LoopTask {
    pub fn audit_ok(&self) -> bool {
        !self.goal.trim().is_empty()
            && !self.worktree_branch.trim().is_empty()
            && self.worktree_branch != "main"
            && self.worktree_branch != "master"
            && !self.maker_peer_id.is_empty()
            && !self.checker_peer_id.is_empty()
            && self.maker_peer_id != self.checker_peer_id
            && self.budget.max_iterations > 0
    }

    /// Prepare a fresh-context Ralph-Loop iteration envelope with `loop-cost` budget & rate-card checks.
    ///
    /// Security: enforces `audit_ok()` (isolated worktree + Maker != Checker), checks `rate_filter`
    /// against `rate_card`, bounds `state_md` and `failing_test_tail` (`CWE-400`), and transitions
    /// to [`LoopStage::BudgetExhausted`] on cap exhaustion.
    pub fn next_ralph_envelope(
        &mut self,
        state_md: &str,
        failing_test_tail: &str,
        tokens_used: u64,
        crypto_micro_usd: u64,
    ) -> Result<RalphIterationEnvelope, String> {
        if !self.audit_ok() {
            return Err(
                "loop task failed audit_ok (worktree or maker/checker split invalid)".into(),
            );
        }
        if let (Some(filter), Some(card)) = (&self.rate_filter, &self.rate_card) {
            if !filter.matches_rate_card(card) {
                return Err("provider rate_card violates consumer rate_filter".into());
            }
        }
        if !self
            .budget
            .record_iteration(tokens_used, crypto_micro_usd)?
        {
            self.stage = LoopStage::BudgetExhausted;
            return Err("loop-cost budget exhausted".into());
        }
        Ok(RalphIterationEnvelope {
            task_id: self.id.clone(),
            iteration: self.budget.used_iterations,
            worktree_branch: self.worktree_branch.clone(),
            state_md_excerpt: truncate_utf8(state_md, MAX_STATE_MD_EXCERPT_BYTES),
            failing_test_tail: tail_utf8(failing_test_tail, MAX_FAILURE_TAIL_BYTES),
        })
    }

    /// Enforce Kanban human-gate and independent Checker pass before marking Completed (`NIST AC-3`).
    pub fn approve_kanban_completion(&mut self, checker_passed: bool) -> Result<(), String> {
        if !self.audit_ok() {
            return Err("loop task failed audit_ok".into());
        }
        if self.stage == LoopStage::BudgetExhausted {
            return Err("cannot complete budget-exhausted task".into());
        }
        if !checker_passed {
            return Err("checker verification has not passed".into());
        }
        if !self.human_approved {
            return Err("Kanban human approval required before completion".into());
        }
        self.stage = LoopStage::Completed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_ledger::ChargingStrategy;

    #[test]
    fn validates_worktree_and_peer_split() {
        let task = LoopTask {
            id: "t1".into(),
            goal: "Build feature".into(),
            worktree_branch: "feat/loop".into(),
            stage: LoopStage::MakerExecute,
            maker_peer_id: "peer-a".into(),
            checker_peer_id: "peer-b".into(),
            budget: LoopBudget::default(),
            payment_type: PaymentType::Free,
            rate_card: None,
            rate_filter: None,
            human_approved: false,
        };
        assert!(task.audit_ok());
    }

    #[test]
    fn ralph_envelope_enforces_budget_clamping_and_kanban_gate() {
        let mut task = LoopTask {
            id: "t2".into(),
            goal: "Fix test".into(),
            worktree_branch: "feat/ralph".into(),
            stage: LoopStage::MakerExecute,
            maker_peer_id: "peer-maker".into(),
            checker_peer_id: "peer-checker".into(),
            budget: LoopBudget {
                max_iterations: 2,
                max_tokens: 1_000,
                max_crypto_micro_usd: 500,
                used_iterations: 0,
                used_tokens: 0,
                used_crypto_micro_usd: 0,
            },
            payment_type: PaymentType::Free,
            rate_card: Some(ProviderRateCard::default()),
            rate_filter: Some(ConsumerRateFilter::default()),
            human_approved: false,
        };

        let long_state = "s".repeat(MAX_STATE_MD_EXCERPT_BYTES + 200);
        let long_log = format!("{}test_foo failed", "\u{e9}".repeat(MAX_FAILURE_TAIL_BYTES));
        let env = task
            .next_ralph_envelope(&long_state, &long_log, 600, 0)
            .expect("first iteration fits");
        assert_eq!(env.iteration, 1);
        assert_eq!(env.state_md_excerpt.len(), MAX_STATE_MD_EXCERPT_BYTES);
        assert!(env.failing_test_tail.len() <= MAX_FAILURE_TAIL_BYTES);
        assert!(env.failing_test_tail.ends_with("test_foo failed"));

        // Second iteration exceeding token cap transitions to BudgetExhausted.
        assert!(task.next_ralph_envelope("ok", "", 500, 0).is_err());
        assert_eq!(task.stage, LoopStage::BudgetExhausted);
        assert!(task.approve_kanban_completion(true).is_err());

        // Reset budget to verify Kanban human gate and rate-filter rejection.
        task.stage = LoopStage::CheckerVerify;
        task.budget.max_tokens = 5_000;
        assert!(task.approve_kanban_completion(false).is_err());
        assert!(task.approve_kanban_completion(true).is_err());
        task.human_approved = true;
        task.approve_kanban_completion(true).expect("approved");
        assert_eq!(task.stage, LoopStage::Completed);

        // Rate-card exceeding consumer filter is rejected.
        task.rate_card = Some(ProviderRateCard {
            strategy: ChargingStrategy::PerToolCall,
            per_tool_call_micro_usd: 100,
            ..Default::default()
        });
        assert!(task.next_ralph_envelope("state", "", 10, 0).is_err());
    }
}
