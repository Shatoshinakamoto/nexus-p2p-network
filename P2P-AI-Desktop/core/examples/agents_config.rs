//! agents_config -- test helper: writes the Coding agents page's files with the real `agents` module, so a check can
//! run the real Claude Code and Codex CLI against a gateway (P2P-AI-Gateways/Go/internal/gateway/
//! agent_clis_test.go, gated on P2P_AGENT_CLI_BIN and P2P_AGENT_CONFIG_BIN).
//!
//! Usage: `agents_config <data-dir> <codex-home> <gateway-url> <model> <effort> <agent>...`
//! The key is read from the environment variable P2P_AGENT_KEY, never from the argument list, so it does not show in
//! a process listing (CWE-214). Prints one launcher path per agent.
//!
//! Security: development tool only, not shipped in the app (examples are not part of the release build). Every value
//! passes the same allow-lists as the app (agents::apply / agents::save_key).

use p2p_desktop_core::agents::{apply, save_key, Choice, Paths};
use std::path::PathBuf;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 6 {
        eprintln!("usage: agents_config <data-dir> <codex-home> <gateway-url> <model> <effort> <agent>...");
        std::process::exit(2);
    }
    let p = Paths {
        root: PathBuf::from(&a[0]).join("agents"),
        codex_home: PathBuf::from(&a[1]),
        path_var: std::env::var_os("PATH"),
        windows: cfg!(windows),
    };
    let key = std::env::var("P2P_AGENT_KEY").unwrap_or_default();
    if let Err(e) = save_key(&p, &key) {
        eprintln!("save key: {e}");
        std::process::exit(1);
    }
    for agent in &a[5..] {
        let c = Choice {
            agent: agent.clone(),
            gateway_url: a[2].clone(),
            model: a[3].clone(),
            effort: a[4].clone(),
            context_tokens: 131_072,
            ca_file: None,
        };
        match apply(&p, &c) {
            Ok(r) => println!("{}", r.launch),
            Err(e) => {
                eprintln!("{agent}: {e}");
                std::process::exit(1);
            }
        }
    }
}
