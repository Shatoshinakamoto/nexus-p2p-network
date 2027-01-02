# Build steps: goals the audit reopened

Written 2027-01-02 from `main`. The goals are on the audit page (`AUDIT-GOALS.md` in the monolithic repository, kept by
another thread: do not edit it). In each one the code exists and the running program does not call it. Build the
connecting step and test it through the route, page or command. A test of the function alone is not enough. Rules:
[BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. Package names are under `P2P-AI-Gateways/Go/internal`; see also
[PACKAGES.md](PACKAGES.md).

| Goal | Connect it like this | Check through that way |
|---|---|---|
| `U17` orchestrator (`P2P-ORCH-01..07`) | `gateway/subthread_sync.go` (`SubthreadBoard.PostMessage`, `MessagesForParent`, `ReconcileSubthreads`) and `subthread_nxu.go` (`VerifyOrchestratorDelta`, `AggregateValidDeltas`) are called by no other file. Add routes for the board behind a scoped key and an off setting, and verify every delta before it is used | over HTTP: post, read, reconcile; an unsigned or foreign delta is refused; one tenant cannot read another's board |
| `P2P-NEXT-LOOP-02` capped loop | `P2P-AI-Desktop/core/src/loop_engine.rs` and `loopguard` have no caller. A node runs a loop from a request or command with step, time and spend caps and a fresh context each round | the loop stops at each cap; cancel stops it |
| `P2P-NEXT-LOOP-03` council and human gate | call `loopcouncil` (`VerifyMakerChecker`, `TallyCouncilVotes`) from the loop; add the approve or refuse step to the desktop app | nothing runs before the person approves; a refused step is recorded; desktop test and screenshot |
| `P2P-NEXT-PAY-01` receipts | a served request writes both receipts (credits and dual ledger) once; `GET /v1/p2p/receipts` (`gateway/dual_ledger.go`) shows them | one request gives exactly one of each; a retry adds none |
| `P2P-NEXT-PAY-02` wallet and settlement | call `CheckPayment`/`ReservePayment` and `SettleBatch` (`paydual`) when a session settles; auto-pay off by default | over the limit or auto-pay off: no payment; the splits add up to the total |
| `P2P-NEXT-PAY-03` chain registry | the ledger paths look chains up in `ChainRegistry` and keep receipts in `ReceiptIndex` | an unknown chain is refused. No live exchange or chain calls without the owner |
| `P2P-NEXT-NET-03` transport health | `GET /v1/admin/mesh/discovery` returns `SummarizeTransportLadder`; show it in the desktop app | admin only; a failed transport shows as failed |
| `NSR-20..26` pooled small devices | `poolgroup` is imported by no program code; `pooltier` reads `GATEWAY_POOLED_TIERS`. Form a group at node join, place the request on it, split credits | with `GATEWAY_POOLED_TIERS=on` a chat request is served by a group of two node processes; off, behaviour is unchanged; a member leaving fails closed |

Money rows never move real money in a test.

![Mock-up, not the real app: approving a loop step](mock-loop03-approve.png)

*Mock-up. Not built. Values are invented.*
