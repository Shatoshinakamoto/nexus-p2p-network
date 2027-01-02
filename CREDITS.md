# Credits and inspirations

<!--
  Purpose: name the projects, papers and people whose ideas shaped P2P-AI designs, separately from NOTICE (which
  lists third-party code and licences actually shipped or linked). An entry here does NOT mean code was copied.
  When code, data or assets from any project are added, NOTICE must name them with their licence first.
  Trust boundaries: none (documentation).
-->

P2P-AI is licensed under Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). This page credits the work
that inspired designs in this repository, mostly the 2026-12-03 brainstorm in
[docs/brainstorm/](docs/brainstorm/Brainstormed.md). Unless an entry says otherwise, **no code, text or assets were
copied**. Only ideas were used, and each design was written independently. Product and project names are
trademarks of their owners, and none of them endorses P2P-AI.

## Projects

| Project | Licence (checked 2026-12-03) | What inspired us | Where |
|---|---|---|---|
| [FocusQueue](https://github.com/haelyra/FocusQueue) by haelyra | **No licence published.** All rights reserved by its author, so we use ideas only: no code, assets, text or screenshots | Projects → tasks → agents; **one central plan per task** that every agent reads; a git worktree, branch and terminal pane per agent; Today's Focus ordering; a context view; "clean finish" that archives unmerged work | [03 MP-3](docs/brainstorm/03-mid-prompt-and-long-horizon-agents.md), [08 section 3](docs/brainstorm/08-private-frontend-and-routing-studio.md) |
| [arena-nexus-engine](https://github.com/Shatoshinakamoto/arena-nexus-engine) `P2P-AI/` research package (project-owned) | Project-owned research notes; no licence change | Engine classes as separate measured execution modes, host-level resource groups so two engines on one volunteer are not counted twice, model-only + tool-only pairing, automatic mixed cells; FocusQueue credited there too | [restructure plan](docs/restructure/NEXUS-NODES-RESTRUCTURE.md), [engine routing and auto clusters](docs/features/engine-routing-and-auto-clusters.md) (2026-12-05) |
| [Sheprd](https://github.com/sheprd-labs/sheprd) by Fabien Penso and contributors | Apache-2.0 (checked 2026-12-21) | Personal fleet as one workspace: signed membership log, blind relay with a dial allow-list, person-first machine leases (Human > Agent > Automation), smart dispatch, teleport; ideas only, no code copied | [Sheprd concepts plan section 4.7](docs/roadmap/SHEPRD-CONCEPTS-PLAN.md) (2026-12-21) |
| [omasheet](https://github.com/librasteve/omasheet) by librasteve | MIT (checked 2026-12-21) | Numbers that carry their unit and their uncertainty, exact money, reports calculated from plain-text sheets; ideas only, no code copied | [Omasheet concepts rows](docs/roadmap/OMASHEET-CONCEPTS.md) (2026-12-26) |
| [NEXUS Engine](https://github.com/Shatoshinakamoto/nexus-engine) | MIT OR Apache-2.0 | The `Brainstormed.md` notebook structure; mid-prompt injection modes (MPX), sweep modes, ternary kernels, sliced swarms, ToolCards and Airlock, its P2P-AI profile | Every brainstorm page; also in [NOTICE](NOTICE) |
| [google-research/era](https://github.com/google-research/era) | Apache-2.0 | LLM plus tree search over candidates scored by a sandboxed evaluator | [03 MP-5](docs/brainstorm/03-mid-prompt-and-long-horizon-agents.md), [08](docs/brainstorm/08-private-frontend-and-routing-studio.md) `search` |
| [google-research/paper-orchestra](https://github.com/google-research/paper-orchestra) | Apache-2.0 | Role-specialised agent "orchestra" with separate writer and reflection models | [03](docs/brainstorm/03-mid-prompt-and-long-horizon-agents.md) |
| [google-research/cloud-ai-research](https://github.com/google-research/cloud-ai-research), OO-Harness | Apache-2.0 | Evolving an agent harness as a class tree of seams, gated per failure cluster | [03 MP-5](docs/brainstorm/03-mid-prompt-and-long-horizon-agents.md), Brainstormed.md EV-4 |
| [google-research/google-research](https://github.com/google-research/google-research): `speculative_cascades`, `cache_replacement`, `cogentic_research_papers`, `hyperattention`, `memory_efficient_attention` | Apache-2.0 | Deferral rules for cascades; learned cache eviction; prove/verify orchestration; long-context attention background | [01](docs/brainstorm/01-runtime-math-and-throughput.md), Brainstormed.md section 10 |
| [google-research/language](https://github.com/google-research/language), [google-research/mint](https://github.com/google-research/mint) | Apache-2.0 | Retrieval background (`orqa`, `realm`, search agents); mint read, low relevance | [research-sources.md](docs/brainstorm/research-sources.md) |
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) (commit `583808247`, checked 2026-12-26) | Apache-2.0 | The set of operations of a sandbox life cycle, an end time that has to be renewed, a policy for the way out beside the sandbox. Ideas only; no code was copied | [PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md section 4](docs/roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md) |
| Product patterns: Grok, ChatGPT, Claude Desktop, Google AI Studio, Google Antigravity, OpenAI Codex, Hermes Agent, OpenClaw | — | Feature patterns (projects, canvases, compare mode, agent managers, review-before-apply, MCP, skills) listed in the frontend design | [08 section 1](docs/brainstorm/08-private-frontend-and-routing-studio.md) |

## Research

* **DeepMind systems.**
  * AlphaEvolve (evolutionary coding with evaluators) and AlphaTensor (Fawzi et al., *Nature* 2022).
  * AlphaDev (Mankowitz et al., *Nature* 2023) and AlphaGeometry (Trinh et al., *Nature* 2024).
  * AlphaProof (Hubert et al., *Nature* 2025).

  They shaped the "propose, evaluate, keep only measured winners" pattern in Brainstormed.md section 10 and 02.
* **Strassen (1969)**, and Winograd's variant, behind the matrix-math analysis in 01 and calculations.md.
* **BitNet b1.58 2B4T** (Ma et al., arXiv 2504.12285) and **The Mamba in the Llama** (Wang et al., NeurIPS 2024,
  arXiv 2408.15237), behind the ternary and hybrid models in 01.
* **Speculative decoding** (Leviathan, Kalman, Matias 2023) and speculative cascades (Narasimhan et al., ICLR 2025).
* **Queueing and systems.**
  * Erlang C.
  * The power of two choices (Mitzenmacher).
  * GPipe (Huang et al. 2019).
  * CRDTs (Shapiro et al. 2011).
  * Hybrid logical clocks (Kulkarni et al. 2014).
  * Merkle trees (Merkle 1987).
* **Pass 6 research** (ideas and numbers only, no code used):
  * TurboQuant (Zandieh, Daliri, Hadian, Mirrokni, ICLR 2026), behind rotated low-bit KV in brainstorm 16.
  * SpinQuant (Liu et al. 2024), QuaRot (Ashkboos et al. 2024) and QuIP# (Tseng et al. 2024), behind rotation
    before quantization.
  * CompactifAI (Tomut et al. 2024), behind tensor-network (MPO) compression.
  * Evolutionary model merging (Akiba et al., Sakana AI, 2024/2025), behind EVO-2.
  * Evolutionary programming (L. J. Fogel, 1960s, and later fast-EP work), behind EVO-1.
  * SGLang RadixAttention (Zheng et al. 2024) and vLLM automatic prefix caching (vLLM project, Apache-2.0),
    behind prefix-affinity routing.
* **Pass 9 research** (ideas and numbers only, no code used; checked 2026-12-04):
  * DistServe (Zhong et al., OSDI 2024) and Splitwise (Patel et al., ISCA 2024), behind the KV-shipping break-even
    and phase-aware routing in brainstorm 19.
  * Sarathi-Serve (Agrawal et al., OSDI 2024) and lookahead decoding (Fu et al., ICML 2024), background for
    chunked prefill and draftless speculation.
  * "Speculative Decoding Speeds Tool Calls, Not Agent Loops" (Towards Data Science, 2026-11-27), whose
    measurements and Amdahl check put the prefix cache before speculation (D43).
  * Ollama (MIT) `draft_num_predict` documentation and API types, read to confirm the node-side switch.
  * M. Horowitz, "Computing's Energy Problem" (ISSCC 2014), behind the joules-per-token table.
  * Pollaczek–Khinchine, Kingman, Cobham and Kleinrock (queueing); Bloom, Cormode–Muthukrishnan (Count-Min) and
    Flajolet et al. (HyperLogLog) for sketches; Freund–Schapire (Hedge); Kuramoto (coupled oscillators).
* **Pass 10 research** (license-aware routing; checked 2026-12-04):
  * [choosealicense.com](https://choosealicense.com) (`github/choosealicense.com`; content CC BY 3.0, code MIT): the
    47 license templates and the `rules.yml` permission/condition tags behind the project rules and the detection
    test in `scripts/license_policy.py`. The templates are read from a local checkout at run time; none are copied
    into this repository. The "three doors" project-license flow in brainstorm 20 follows its home page.
  * [licensee](https://github.com/licensee/licensee) (MIT): the Sørensen–Dice similarity method, the 98 % confidence
    threshold and bigrams against word scrambling. Only the method is reused; no code was copied.
  * The [SPDX](https://spdx.org/licenses/) license list and expression syntax (identifiers and `AND`/`OR`/`WITH`).
  * Model license texts and model cards read for the facts table: Meta Llama 3.2 Community License and use policy
    (`meta-llama/llama-models`), Gemma Terms of Use, Qwen Research License and Qwen model cards, Mistral AI
    Non-Production License, Microsoft phi-4, BigCode StarCoder2 (OpenRAIL-M), Jina embeddings v3, DeepSeek-Coder-V2.
    They are cited, not redistributed.
* **Microsoft Azure Quantum concept pages**: superposition, interference, algorithms, error correction and the
  others. They are background for the classical "quantum mimicry" mapping in 01, which claims no quantum
  speed-up.

The full list of sources, with what each changed, is in
[docs/brainstorm/research-sources.md](docs/brainstorm/research-sources.md).

## 2026-12-31 Research Wave Additions (ideas only, no code copied)

Full 32-video & repo attribution table: [`Nexus-Mono-Repo/CREDITS.md`](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/CREDITS.md). Added concepts:
- **OpenLife** (`arXiv:2606.31046`, CC BY 4.0) — adaptive wakes, anti-slop caps, CAPTCHA honesty, unsolicited-token quarantine, quote-only escrow (`internal/openlife`).
- **StrideKV** (`iPPLab/StrideKV`, Apache-2.0, `arXiv:2612.35527`) — uniform `s=2` batch-sync refresh (`internal/stridekv`).
- **HorizonKV** (`ashhart/HKV`, MIT, `issues/1`) — honest 4-bucket KV accounting (`internal/kvreceipt`).
- **Rattle** (`anthropics/rattle`, Apache-2.0) — `requires`/`ensures` leaf contracts (`internal/rattlecheck`).
- **SmolSwarm** (`huggingface/smol-swarm`, Apache-2.0) — async shared board protocol (`internal/smolswarm`).
- **Blood** (`anomalyco/blood`, MIT) / **BloodV2** / **FTLC** (`rysana-os/ftlc`, MIT + runtime exception; FTLC trademark respected) — fast inner-loop toolchains (`internal/toolchains`).
- **Heretic** (`p-e-w/heretic`, **AGPL-3.0-or-later**) — opt-in arm's-length CLI-only descriptor (`internal/heretic`, zero code copied/linked).
- **Dory 2.0** (`arXiv:2610.12582`), **Magnitude** / `llama.cpp #33698`, **LittleBit** (non-commercial math ref only), **Octopus OS** (`miuuyy/octopus-os`, MIT), **Smith Chart** Möbius `Γ`, **EHT/VLBI** (Black-Hole Whitepaper), and **20-PU** taxonomy (`internal/hwtier`, `internal/umfs`).

## Adding a credit

Add a row when an outside idea shapes a design. Name the licence as checked, and the date. If code, data, models
or assets are ever brought in, add them to [NOTICE](NOTICE) with their licence in the same change, and keep
their licence files.
