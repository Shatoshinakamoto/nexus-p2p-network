//! p2p_desktop_core -- the desktop app's Rust core (restructure step 6, docs/restructure/desktop-app.md).
//!
//! Purpose: the app is the front door to `deploy/volunteer` (ADR-025, docs/restructure/README.md section 7). Every
//! choice a person can make comes from one list, `deploy/volunteer/options.json`. This crate reads that list
//! ([`options`]), checks the choices someone made in the app, and turns them into the argument list for
//! `deploy/volunteer/setup.sh` ([`args`]). It also imports a gateway's join file ([`join`]) and, for a gateway, writes one ([`issue`]) and approves
//! attached nodes through the gateway's admin API ([`admin`]), and lists, makes and deletes API keys ([`keys`]).
//! It also reads an existing setup's choices back from its `.env` ([`current`]) and checks this computer for Docker and
//! Ollama ([`host`]) and picks the container engine, Docker or Podman ([`engine`]). It also installs Ollama on
//! this computer through Ollama's own release installers and checks its answer ([`ollama`]). For the R2 pages it reads this setup's containers and a gateway's overview, live jobs and audit log
//! ([`observe`]), read-only, and more read-only gateway views: scheduler explanations, missions, federation, the
//! settings reference and experimental features ([`insight`]), and keeps checked gateway settings in the setup
//! folder's `gateway-settings.env` ([`gwsettings`]), and runs the admin actions ported from the website
//! (rebalance, node drain/quarantine/ready: [`control`]; federation: [`federation`]; mission pause, resume and stop,
//! the missions switch and idle evaluations: [`experimental_control`]).
//! It has no GUI, so it builds and is tested on every platform; the Tauri shell calls it through typed commands.
//!
//! Inputs and trust boundaries:
//!
//! * `options.json`: shipped with the app, but parsed as untrusted text with a size cap and full validation
//!   (a damaged or edited file must fail closed, NIST SI-10).
//! * The person's choices from the webview: untrusted; every value is checked against the list's allow-lists
//!   (choice values, number ranges, regex patterns) before it can reach an argument (CWE-20, ASVS V5.1).
//!
//! Outputs: a `Vec<String>` of separate arguments for `setup.sh`. It is never joined into a shell string, so no
//! value can become a command (CWE-78) or a second option (CWE-88).
//!
//! Security controls: allow-list validation (CWE-20), argument arrays (CWE-78, CWE-88), no value that starts with
//! `-` (CWE-88), secrets passed only as file paths (CWE-214), errors that name the option but never echo its value
//! (CWE-532, CWE-117), a second confirmation for every choice that opens something (`opens`, NIST CM-7),
//! linear-time regex (CWE-1333).
//!
//! The Connectivity page (ADR-026 phase 5) reads the NAT check and the connectivity agents' logs ([`connectivity`]).
//! The split model (setup.sh --split-model) is described from its own files, and the helper's fixed start command
//! comes from [`split`].
//!
//! The setup files themselves are embedded in the binary and written to the app's data folder ([`bundle`]), so a
//! volunteer needs no copy of the repository (docs/features/bundled-setup.md). When setup leaves the Windows VM out
//! (no KVM), [`virt`] gives the steps to turn virtualization on for this OS and runs the few fixes the app can make.
//! Windows jobs on this computer (setup.sh --windows-jobs codex-elevated, ADR-037 P2) use [`winjobs`]: where the
//! runner and the Codex helper are, what the helper answers, and the runner's fixed settings.
//!
//! The Usage page (B4, 2026-12-12) reads month totals, a year of daily totals and the tokens-saved ledger
//! ([`usage`]), read-only, tokens only. The Coding agents page points Claude Code and Codex CLI on this computer at a
//! gateway through separate files the agents load on request, with the key in one owner-only file ([`agents`]).
//!
//! The Network page's benchmark provider ([`bench_kit`], 2026-12-26) scores public models for a gateway with the programs
//! that an installer can carry.
//!
//! Minimum hardware per option ([`hardware`], 2026-12-06): the facts of this computer and which choices it can run;
//! the Setup page greys out the rest with the reason, and the shell refuses them again before setup runs.
//!
//! Dependencies: serde and serde_json (parsing), regex (the list's patterns); see Cargo.toml.

pub mod account;
pub mod admin;
pub mod agents;
pub mod args;
pub mod bench_kit;
pub mod boards;
pub mod builtin;
pub mod bundle;
pub mod connectivity;
pub mod contributor;
pub mod control;
pub mod crypto_ledger;
pub mod current;
pub mod engine;
pub mod experimental_control;
pub mod federation;
pub mod file_history;
pub mod files_mcp;
pub mod foreground_yield;
pub mod gwsettings;
pub mod hardware;
pub mod host;
pub mod hosting;
pub mod insight;
pub mod issue;
pub mod join;
pub mod keys;
pub mod lending;
pub mod loop_engine;
pub mod master_list;
pub mod network;
pub mod node_local;
pub mod observe;
pub mod ollama;
pub mod operator;
pub mod options;
pub mod orch;
pub mod pages;
pub mod payments;
pub mod polyglot_mesh;
pub mod reach_ops;
pub mod rustyfiles;
pub mod security;
pub mod setup_info;
pub mod split;
pub mod usage;
pub mod virt;
pub mod wait_dag;
pub mod winjobs;

pub use admin::{Admin, AdminError, Attached, AttachedNode};
pub use args::{build_args, ArgError, Request};
pub use current::Current;
pub use issue::{issue, issue_with, IssueError, Issued};
pub use join::{JoinError, JoinFile};
pub use keys::KeyRow;
pub use options::{Catalog, CatalogError, Kind, OptionDef};
