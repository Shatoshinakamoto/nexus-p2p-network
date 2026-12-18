//! Loop Engineering, Ralph-Loop & LoopTroop orchestration for `P2P-AI-Desktop`
//! (`P2P-NEXT-LOOP-*`). Supports both free dev orchestrations (no wallet
//! required) and paid/rate-filtered dev orchestrations across token & tool/sandbox nodes.

use crate::crypto_ledger::{ConsumerRateFilter, PaymentType, ProviderRateCard};
use serde::{Deserialize, Serialize};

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
            && !self.maker_peer_id.is_empty()
            && !self.checker_peer_id.is_empty()
            && self.maker_peer_id != self.checker_peer_id
            && self.budget.max_iterations > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
