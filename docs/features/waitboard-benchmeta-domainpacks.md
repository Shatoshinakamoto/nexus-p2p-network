# WaitBoard, Benchmark Meta-Metrics, and Domain Starter Packs (`U40` / `U41` / `U42`)

Status: Library leaves implemented and unit-tested (not yet wired into live HTTP routes or desktop UI panels).

## Scope

1. **Parallel WaitBoard (`WAIT-04`)** — `P2P-AI-Gateways/Go/internal/waitboard`
   - Bounded non-interrupting parallel wait timers (`1 s` to `900 s`, max `16` active per tenant, `7200 s` default tenant budget).
   - Zero busy-wait polling (`time.AfterFunc` + closed `Done()` channel, `CCR-1` / `CCR-5`).
   - Reactive `ResolveEvent(tenant, eventID)` early wakeups and `ReadyTasks(tenant, tasks)` ready-queue filtering.
   - Security: CSPRNG wait IDs (`CWE-330`), strict tenant isolation returning `ErrNotFound` on cross-tenant access (`CWE-639` / `CWE-203`), bounded labels/IDs/event subscriptions (`CWE-20` / `CWE-400`).

2. **Benchmark Meta-Metric Separation (`RUBRIC-05`)** — `P2P-AI-Gateways/Go/internal/benchmeta`
   - Pure integer micro-unit helpers separating candidate `task_score` from `judge_mae`, `mae_regression`, `retrieval_mrr`, and `multi_rater_agreement`.
   - `AliasWarning` clarifies `MEA` (typo for `MAE`) and `MRA` (`retrieval_mrr` vs. `multi_rater_agreement`).
   - `ComputeJudgeWeight` returns `0` when calibration items `< 10`, `MAE > 0.15`, or agreement `< 0.60`, decaying linearly from `1.0` to `0.0` as `MAE` rises toward `0.15`.
   - `BuildDisplayBadges` emits strictly role-tagged badges (`candidate`, `retrieval`, `numeric_task`, `meta_grader`) so grader errors are never averaged into candidate scores (`NIST AU-10`).

3. **Domain Starter Packs & `SPEC2PROJ` DAG Validator (`PACK-02`, `PACK-04`)** — `P2P-AI-Gateways/Go/internal/domainpacks`
   - Declarative catalog of 8 starter packs across 5 hardware profiles, all `DefaultEnabled: false` (`CCR-2`), `SilentDownloadPolicy: "deny"`, and `RequiresDraftBanner: true` for CAD/blueprint/UE5 blueprint packs.
   - `ValidateSpecDag` runs Kahn's topological sort, propagates ancestry sets, rejects cycles/unknown deps/unsafe paths (`CWE-22`, `CWE-400`), and forbids overlapping file claims between concurrent tasks.
