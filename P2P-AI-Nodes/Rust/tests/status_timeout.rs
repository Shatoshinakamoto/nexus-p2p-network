//! Tests of the bounded Ollama status reads (src/ollama.rs `status_read`, NODE-SPEC 3 "Heartbeats while busy"):
//! /api/tags and /api/ps run on the heartbeat loop and before a job is acknowledged, so a busy backend may hold them up
//! for at most `StatusBounds::timeout`, after which the last good answer (at most `stale` old) is used; with nothing
//! usable cached a read gets `cold`. Same cases as the Python node's tests/test_status_timeout.py and the TypeScript
//! node's test/status_timeout.test.ts.
//! Security: bounded waits (CWE-400); a stale answer is only the node's own earlier reading and expires; a read
//! time-out does not open the breaker, while a dead backend still fails fast (fail closed, NIST SI-17).
use p2pnode::http::READ_TIMEOUT;
use p2pnode::ollama::{Ollama, StatusBounds, PULL_IDLE};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A loopback backend whose every answer waits `delay` ms (one thread per connection, `Connection: close`), until
/// `stop` is set; then the listener is dropped and connects are refused.
struct Slow {
    url: String,
    delay: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn slow_backend() -> Slow {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let delay = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (d2, s2) = (delay.clone(), stop.clone());
    std::thread::spawn(move || loop {
        if s2.load(Ordering::SeqCst) {
            return;
        }
        match l.accept() {
            Ok((mut s, _)) => {
                let d = d2.load(Ordering::SeqCst);
                std::thread::spawn(move || {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    std::thread::sleep(Duration::from_millis(d));
                    let body = format!(
                        r#"{{"models":[{{"name":"m:1b","model":"m:1b","digest":"{}","size":10,"size_vram":5}}],"version":"x"}}"#,
                        "A".repeat(64)
                    );
                    // The client may have given up (the time-out under test); a failed write is expected then.
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    });
    Slow { url, delay, stop }
}

/// Shortened bounds, the same as the other nodes' tests.
fn bounds() -> StatusBounds {
    StatusBounds {
        timeout: Duration::from_millis(300),
        stale: Duration::from_millis(1500),
        cold: Duration::from_millis(1000),
        retry: Duration::from_millis(2000),
    }
}

fn client(url: &str) -> Ollama {
    Ollama::with_limits(url, false, PULL_IDLE, bounds())
}

#[test]
fn slow_status_read_returns_last_good_answer_fast() {
    let b = slow_backend();
    let o = client(&b.url);
    assert_eq!(o.tags().unwrap()[0].name, "m:1b");
    assert_eq!(o.ps().unwrap()[0].digest, "a".repeat(64));
    b.delay.store(2000, Ordering::SeqCst); // busy now: every status read would take 2 s
    let t0 = Instant::now();
    assert_eq!(o.tags().unwrap()[0].name, "m:1b");
    assert_eq!(o.ps().unwrap()[0].name, "m:1b");
    let took = t0.elapsed();
    assert!(
        took < Duration::from_millis(1500),
        "a slow backend held the status reads up for {took:?}"
    );
    assert!(!o.down(), "a read time-out opened the breaker");
    b.stop.store(true, Ordering::SeqCst);
}

#[test]
fn within_retry_window_cached_answer_is_used_without_new_wait() {
    let b = slow_backend();
    let o = client(&b.url);
    o.ps().unwrap();
    b.delay.store(2000, Ordering::SeqCst);
    o.ps().unwrap(); // times out once (300 ms)
    let t0 = Instant::now();
    o.ps().unwrap();
    assert!(
        t0.elapsed() < Duration::from_millis(150),
        "the read waited for the backend again inside the retry window"
    );
    b.stop.store(true, Ordering::SeqCst);
}

#[test]
fn stale_answer_expires() {
    let b = slow_backend();
    let o = client(&b.url);
    o.ps().unwrap();
    b.delay.store(3000, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(1600)); // past `stale`
    let e = o.ps().unwrap_err();
    assert!(format!("{e:?}").contains(READ_TIMEOUT), "{e:?}");
    b.stop.store(true, Ordering::SeqCst);
}

#[test]
fn with_nothing_cached_a_read_gets_the_longer_cold_bound() {
    let b = slow_backend();
    let o = client(&b.url);
    b.delay.store(600, Ordering::SeqCst); // longer than `timeout`, shorter than `cold`
    assert_eq!(
        o.tags().expect("a first read was cut at the short bound")[0].name,
        "m:1b"
    );
    b.delay.store(1500, Ordering::SeqCst); // longer than the cold bound too
    let o2 = client(&b.url);
    let t0 = Instant::now();
    let e = o2.ps().unwrap_err();
    assert!(format!("{e:?}").contains(READ_TIMEOUT), "{e:?}");
    assert!(
        t0.elapsed() < Duration::from_millis(1400),
        "the cold read was not bounded"
    );
    assert!(!o2.down(), "a read time-out opened the breaker");
    b.stop.store(true, Ordering::SeqCst);
}

#[test]
fn backend_that_is_gone_fails_fast_and_is_never_hidden_behind_the_cache() {
    let b = slow_backend();
    let o = client(&b.url);
    o.ps().unwrap();
    b.stop.store(true, Ordering::SeqCst);
    // Wait until the listener is dropped: connects are then refused.
    let hp = b.url.trim_start_matches("http://").to_string();
    let end = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(&hp).is_ok() {
        assert!(Instant::now() < end, "the mock backend did not close");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(o.ps().is_err());
    assert!(o.down(), "a refused connect did not open the breaker");
    assert!(o.tags().is_err());
}
