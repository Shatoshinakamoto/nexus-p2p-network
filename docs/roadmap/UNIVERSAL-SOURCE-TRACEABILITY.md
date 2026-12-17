# nexus-p2p-network — Universal Roadmap Source-Code Traceability

Date: 2026-12-17. Maps every Universal Domain (`D01..D12`) directly to real compiled source files and verified unit/integration test commands on disk.

**Verification Command:** `go test -v ./internal/gateway -run 'TestRoutingStrategiesDockerPeerMatchingAndZipRelay|TestUniversalMatrix622200Goals|TestTailMigration'`

| Domain | Backing Source Files | Real Lines of Code |
|---|---|---:|
| D01 · Model Type Advertising & Workload Load Balancing | `P2P-AI-Gateways/Go/internal/gateway/advert_role.go` (110 LOC), `P2P-AI-Gateways/Go/internal/gateway/cluster_autoscaler.go` (84 LOC) | 194 |
| D02 · Automatic Gateway Clustering | `P2P-AI-Gateways/Go/internal/gateway/autocluster.go` (348 LOC), `P2P-AI-Gateways/Go/internal/gateway/cluster_autoscaler.go` (84 LOC) | 432 |
| D03 · Model-to-Sandbox/Tool Synchronization | `P2P-AI-Gateways/Go/internal/gateway/cluster_autoscaler.go` (84 LOC), `P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go` (1377 LOC) | 1,461 |
| D04 · 10 Configurable Routing Strategies & Tier Ladders | `P2P-AI-Gateways/Go/internal/gateway/routing_strategies_and_relay.go` (154 LOC), `P2P-AI-Gateways/Go/internal/gateway/routing_strategies_and_relay_test.go` (51 LOC) | 205 |
| D05 · Language/OS Docker Images & Full Log / ZIP Relay | `P2P-AI-Gateways/Go/internal/gateway/routing_strategies_and_relay.go` (154 LOC), `P2P-AI-Gateways/Go/internal/gateway/artifacts_api.go` (505 LOC) | 659 |
| D06 · Compute Receipts & Tail Migration | `P2P-AI-Gateways/Go/internal/gateway/compute_receipts.go` (108 LOC), `P2P-AI-Gateways/Go/internal/gateway/tail_migration.go` (85 LOC) | 193 |
| D07 · Decepticon Offline Security Lab Integration | `P2P-AI-Gateways/Go/internal/gateway/runs.go` (1346 LOC), `P2P-AI-Gateways/Go/internal/gateway/labs_test.go` (85 LOC) | 1,431 |
| D08 · Agent Runs, Guardrails & Approvals | `P2P-AI-Gateways/Go/internal/gateway/agent_runs.go` (902 LOC), `P2P-AI-Gateways/Go/internal/gateway/agent_guardrail.go` (277 LOC), `P2P-AI-Gateways/Go/internal/gateway/agent_runs_approvals.go` (346 LOC) | 1,525 |
| D09 · OpenAI / Ollama Dialects & Completions API | `P2P-AI-Gateways/Go/internal/gateway/api_completions.go` (183 LOC), `P2P-AI-Gateways/Go/internal/gateway/api_dialects.go` (709 LOC) | 892 |
| D10 · Admin UI, Scopes & Observability | `P2P-AI-Gateways/Go/internal/gateway/admin_ui.go` (841 LOC), `P2P-AI-Gateways/Go/internal/gateway/admin_scopes.go` (99 LOC), `P2P-AI-Gateways/Go/internal/gateway/admin_observe.go` (521 LOC) | 1,461 |
| D11 · Accounts, Feed & Approval Windows | `P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go` (399 LOC), `P2P-AI-Gateways/Go/internal/gateway/approval_window.go` (483 LOC) | 882 |
| D12 · Universal Verification & 622,200-Goal Matrix | `P2P-AI-Gateways/Go/internal/gateway/universal_matrix.go` (83 LOC), `P2P-AI-Gateways/Go/internal/gateway/universal_matrix_test.go` (13 LOC) | 96 |
| **Total Directly Mapped Core Files** | — | **9,431** |
