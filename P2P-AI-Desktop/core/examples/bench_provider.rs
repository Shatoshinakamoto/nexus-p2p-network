//! bench_provider -- test helper: does what the Network page's "Make a key on my gateway" and Start do, with the real
//! `bench_kit` module, so scripts/real/nbs_bench_kit_e2e.sh can check them without a window.
//!
//! Usage: `bench_provider <setup-dir> <floor-gb>`. The setup folder holds a gateway setup and the kit (`bench-kit`).
//! Prints what the provider says on standard error, and stops it when its own standard input closes.
//!
//! Security: development tool only, not shipped in the app (examples are not part of the release build). The key goes from
//! the gateway to its file and is never printed (CWE-532); every value passes the module's own checks.

use p2p_desktop_core::bench_kit::{find, info, launch, make_key, save, Provider, Settings};
use p2p_desktop_core::Admin;
use std::path::Path;
use std::time::{Duration, Instant};

fn run(a: &[String]) -> Result<(), String> {
    let [setup, floor_gb] = a else {
        return Err("usage: bench_provider <setup-dir> <floor-gb>".into());
    };
    let setup = Path::new(setup);
    let now = info(setup, None);
    let settings = Settings {
        gateway_url: now.local_gateway,
        floor_gb: floor_gb
            .parse()
            .map_err(|_| "the free space is not a number")?,
        ..Settings::default()
    };
    save(setup, settings, None)?;
    if !now.key_saved {
        make_key(&Admin::from_setup(setup).map_err(|e| e.to_string())?, setup)?;
    }
    let begin = Instant::now();
    let l = launch(setup, &find(setup, None).ok_or("there is no kit")?)?;
    let ms = begin.elapsed().as_millis();
    eprintln!(
        "app: the kit is checked after {ms} ms; results are signed with {}",
        l.signer
    );
    let (p, mut log) = Provider::start(&l)?;
    let reader = std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::stderr()));
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
    let begin = Instant::now();
    p.stop(Duration::from_secs(30));
    let _ = reader.join();
    eprintln!(
        "app: the provider stopped after {} ms",
        begin.elapsed().as_millis()
    );
    Ok(())
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&a) {
        eprintln!("app: {e}");
        std::process::exit(1);
    }
}
