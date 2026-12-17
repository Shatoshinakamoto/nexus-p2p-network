//! CLI: p2pnode --config node.json [--once] [--print-capabilities] [--version]
use p2pnode::{config, lifecycle, node::Node};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version") {
        println!("p2pnode-rust {}", config::VERSION);
        return 0;
    }
    let mut cfg_path: Option<String> = None;
    let (mut once, mut caps, mut disc, mut log_json) = (false, false, false, false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                cfg_path = Some(args[i + 1].clone());
                i += 1;
            }
            "--once" => once = true,
            "--print-capabilities" => caps = true,
            "--discover" => disc = true,
            "--log-json" => log_json = true,
            _ => {
                p2pnode::elog!(
                    "usage: p2pnode --config <file> [--once] [--print-capabilities] [--discover] [--log-json] [--version]"
                );
                return 2;
            }
        }
        i += 1;
    }
    // SECURITY: JSON mode escapes control characters in every log line (CWE-117).
    let json_on =
        p2pnode::logjson::wanted(log_json, std::env::var("P2P_NODE_LOG_JSON").ok().as_deref());
    p2pnode::logjson::set_json(json_on);
    // PRC-H-02: structured job log fields ride alongside the JSON logs, same decision.
    p2pnode::joblog::set_job_json(json_on);
    let mut cfg = match config::load(cfg_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            p2pnode::elog!("config error: {e}");
            return 2;
        }
    };
    if disc {
        // Suggest mode only: list, never connect (docs/features/node-discovery.md).
        if cfg.discovery.mode != "suggest" && cfg.discovery.mode != "auto" {
            p2pnode::elog!("discovery is off: set \"discovery\": \"suggest\" and \"discovery_directories\" in the config");
            return 2;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let fetch = p2pnode::discovery::real_fetch(false);
        let (list, rejected) = p2pnode::discovery::discover(&cfg.discovery, now, &fetch);
        println!(
            "{}",
            serde_json::to_string_pretty(&p2pnode::discovery::to_json(&list, &rejected)).unwrap()
        );
        return 0;
    }
    let base = cfg.clone(); // the config as written (no gateway yet): every re-selection starts from it
    let mut current = String::new();
    if base.discovery.mode == "auto" {
        current = pick_gateway(&base, &mut cfg);
    }
    // NODE-SPEC 11: SIGINT/SIGTERM (Windows: Ctrl+C, Ctrl+Break) start a graceful shutdown. The handler only sets a
    // flag; the watcher below copies it into the node's stop flag.
    lifecycle::install_signal_handlers();
    loop {
        let node = match Node::new(cfg.clone()) {
            Ok(n) => Arc::new(n),
            Err(e) => {
                p2pnode::elog!("init error: {e}");
                return 2;
            }
        };
        if caps {
            println!(
                "{}",
                serde_json::to_string_pretty(&node.capabilities()).unwrap()
            );
            return 0;
        }
        // load_model/unload_model run on their own thread, so a long pull never stops the heartbeats (NODE-SPEC 3.2).
        node.start_model_worker();
        let stop = node.stop_handle();
        let done = Arc::new(AtomicBool::new(false));
        let switched = Arc::new(AtomicBool::new(false));
        {
            let (stop, done, switched) = (stop.clone(), done.clone(), switched.clone());
            let (dcfg, cur, auto) = (
                base.discovery.clone(),
                current.clone(),
                base.discovery.mode == "auto" && !once,
            );
            std::thread::spawn(move || {
                let mut waited = std::time::Duration::ZERO;
                let tick = std::time::Duration::from_millis(50);
                while !done.load(Ordering::SeqCst) {
                    if lifecycle::signalled() {
                        stop.store(true, Ordering::SeqCst);
                        return;
                    }
                    std::thread::sleep(tick);
                    waited += tick;
                    if auto && waited >= RESELECT_EVERY {
                        waited = std::time::Duration::ZERO;
                        let fetch = p2pnode::discovery::real_fetch(false);
                        // A clearly better open gateway (or the loss of the current one) stops this node cleanly (running
                        // jobs are answered unavailable, as on any shutdown); a failed discovery never switches.
                        if let Ok((p, true)) =
                            p2pnode::discovery::reselect_auto(&dcfg, &cur, now_secs(), &fetch)
                        {
                            p2pnode::elog!(
                                "discovery auto: switching to gateway {} ({:.0} ms)",
                                p.gateway_id,
                                p.median_ms
                            );
                            switched.store(true, Ordering::SeqCst);
                            stop.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                }
            });
        }
        let code = node.run(once);
        done.store(true, Ordering::SeqCst);
        // After a drained shutdown every job has ended; after an abandoned one, process::exit ends the stuck jobs so the
        // shutdown stays bounded (their Ollama connections close with the process).
        let drained = node.drained();
        if drained {
            node.wait_jobs();
        }
        if !switched.load(Ordering::SeqCst) || lifecycle::signalled() || !drained {
            return code;
        }
        current = pick_gateway(&base, &mut cfg);
    }
}

/// How often an auto-mode node looks at the discovery directories again.
const RESELECT_EVERY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Fills `cfg` (a copy of `base`) with the best open gateway, retrying with backoff (5 s doubling to 5 min) until one
/// qualifies; returns that gateway's advert id.
fn pick_gateway(base: &config::Config, cfg: &mut config::Config) -> String {
    let fetch = p2pnode::discovery::real_fetch(false);
    let mut wait = 5u64;
    loop {
        match p2pnode::discovery::resolve_auto(&base.discovery, now_secs(), &fetch) {
            Ok(p) => {
                p2pnode::elog!(
                    "discovery auto: gateway {} ({:.0} ms)",
                    p.gateway_id,
                    p.median_ms
                );
                *cfg = base.clone();
                cfg.gateway_url = p.attach.trim_end_matches('/').to_string();
                cfg.gateway_id = p.node_gateway_id;
                cfg.gateway_public_key_hex = p.node_public_key;
                return p.gateway_id;
            }
            Err(e) => {
                p2pnode::elog!("discovery auto: {e}; retrying in {wait} s");
                std::thread::sleep(std::time::Duration::from_secs(wait));
                wait = (wait * 2).min(300);
            }
        }
    }
}
