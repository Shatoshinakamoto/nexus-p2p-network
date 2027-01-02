//! Live test of the desktop app's P2P-AI-Stuns list (src/master_list.rs, ADR-032 phase 5) against a running master
//! registry, ignored by default.
//!
//! Purpose: proves what the vector tests cannot: the app's real HTTP fetch, size cap and verification against the
//! registry's live `GET /v1/stuns`, with a P2P-AI-Stuns server (`p2preach stuns`) that registered itself.
//!
//! ```text
//! P2P_LIVE_MASTER_REGISTRY=http://127.0.0.1:18787 P2P_LIVE_MASTER_ROOT_KEY=<base64 TEST root key> \
//! P2P_LIVE_MASTER_EXPECT=127.0.0.1:<port> cargo test --test master_stuns_live -- --ignored --nocapture
//! ```
//!
//! The registry is a local test one (plain http on loopback is accepted only there: INSECURE — DEV ONLY). Start it as
//! the private master repository, docs/local-test-run.md does. Security: only TEST keys; nothing leaves this computer.

use p2p_desktop_core::master_list::fetch_master_stuns;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
#[ignore]
fn live_registry_list_is_fetched_and_verified() {
    let reg = std::env::var("P2P_LIVE_MASTER_REGISTRY").expect("P2P_LIVE_MASTER_REGISTRY");
    let root = std::env::var("P2P_LIVE_MASTER_ROOT_KEY").expect("P2P_LIVE_MASTER_ROOT_KEY");
    let expect = std::env::var("P2P_LIVE_MASTER_EXPECT").expect("P2P_LIVE_MASTER_EXPECT");
    let env =
        format!("P2P_MASTER=on\nP2P_MASTER_REGISTRY_URL={reg}\nP2P_MASTER_ROOT_KEYS={root}\n");
    let m = fetch_master_stuns(&env, now());
    println!(
        "state {} servers {:?}",
        m.state,
        m.servers
            .iter()
            .map(|s| format!("{}:{}", s.host, s.port))
            .collect::<Vec<_>>()
    );
    assert_eq!(m.state, "ok", "error: {}", m.error);
    assert!(
        m.preset.split(',').any(|s| s == expect),
        "preset {}",
        m.preset
    );

    // Another root key: the same live list is refused, nothing is shown.
    let other = format!("P2P_MASTER=on\nP2P_MASTER_REGISTRY_URL={reg}\nP2P_MASTER_ROOT_KEYS=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n");
    let bad = fetch_master_stuns(&other, now());
    assert_eq!(bad.state, "error");
    assert!(bad.servers.is_empty() && bad.preset.is_empty());

    // Opted out: nothing is fetched at all.
    assert_eq!(
        fetch_master_stuns(&format!("P2P_MASTER=off\n{env}P2P_MASTER=off\n"), now()).state,
        "opted_out"
    );

    // A list from the future (this computer's clock two hours behind) is refused.
    assert_eq!(fetch_master_stuns(&env, now() - 7200).state, "error");
}
