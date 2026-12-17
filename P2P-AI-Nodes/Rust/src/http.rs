//! HTTP client (ureq/rustls): size-capped responses (CWE-770) and NDJSON streaming.
//! SECURITY: certificate verification is always on for https. The gateway client can add a CA file, a client
//! certificate (mTLS) and a leaf pin (`crate::tls`). Redirects are never followed (CWE-601).
use serde_json::Value;
use std::io::{BufRead, BufReader, Read};
use std::time::Duration;

const MAX_RESPONSE: u64 = 64 << 20;

/// The error text of a read that timed out on a client built with `keep_breaker_on_read_timeout` (the bounded status
/// reads, `crate::ollama::StatusBounds`): the backend is there but slow, which is not a reason to open the breaker.
pub const READ_TIMEOUT: &str = "status read timeout";

/// True when `t` is a read that did not finish in time on a connected socket: ureq's `Io` kind whose cause is an
/// `io::Error` of kind `TimedOut` or `WouldBlock`. On Linux and macOS ureq 2.12 (`stream.rs`) normalises the socket
/// timeout to `TimedOut` "timed out reading response"; on Windows the socket reports WSAETIMEDOUT (10060), which Rust
/// maps to `TimedOut` with the OS text, so the kind is checked, not the text (found by the PC run of PR 614). A
/// refused or timed-out connect is `ConnectionFailed` and a failed lookup is `Dns`, so neither matches. Limitation: a
/// name lookup that alone outlasts the whole bound is reported the same way by ureq (it checks the deadline before the
/// connect), so it counts as a read time-out; the read still fails and the cached answer still expires (fail closed).
fn is_read_timeout(t: &ureq::Transport) -> bool {
    if t.kind() != ureq::ErrorKind::Io {
        return false;
    }
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(t);
    while let Some(e) = src {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            );
        }
        src = e.source();
    }
    false
}

#[derive(Debug)]
pub enum HttpErr {
    Status(u16),
    Other(String),
}

pub struct Client {
    base: String,
    agent: ureq::Agent,
    /// Set on the provider-Ollama clients only (`crate::breaker`): while it is open every request fails at once.
    breaker: Option<std::sync::Arc<crate::breaker::Breaker>>,
    /// Status-read clients only: a read time-out leaves the breaker as it is and is reported as `READ_TIMEOUT`.
    read_timeout_keeps_breaker: bool,
}

impl Client {
    pub fn new(base: &str, timeout: Duration) -> Self {
        Client {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(timeout)
                .redirects(0)
                .build(),
            breaker: None,
            read_timeout_keeps_breaker: false,
        }
    }

    /// The same client, failing fast through `b` while the backend is unreachable (provider Ollama only).
    pub fn with_breaker(mut self, b: std::sync::Arc<crate::breaker::Breaker>) -> Self {
        self.breaker = Some(b);
        self
    }

    /// The same client, but a read that times out (the backend accepted the connection and did not answer in time)
    /// neither opens nor closes the breaker and fails with `READ_TIMEOUT` (NODE-SPEC 3 "Heartbeats while busy").
    /// SECURITY: a busy backend is not a dead one; a lookup or connect failure still opens the breaker (CWE-400).
    pub fn keep_breaker_on_read_timeout(mut self) -> Self {
        self.read_timeout_keeps_breaker = true;
        self
    }

    /// Gateway client with the `tls{...}` settings. With none set it behaves like `new` (built-in roots).
    /// Errors when a TLS file cannot be read or the pin is malformed (the node then refuses to start).
    pub fn new_gateway(
        base: &str,
        timeout: Duration,
        tls: &crate::tls::TlsSettings,
    ) -> Result<Self, String> {
        if !tls.any() {
            return Ok(Self::new(base, timeout));
        }
        let cfg = crate::tls::client_config(tls)?;
        Ok(Client {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(timeout)
                .redirects(0)
                .tls_config(cfg)
                .build(),
            breaker: None,
            read_timeout_keeps_breaker: false,
        })
    }

    /// Client whose every DNS answer passes the NODE-SPEC 10.1 address policy (provider Ollama only).
    /// SECURITY: ureq connects only to resolver-returned addresses, so metadata/remote hosts are refused (CWE-918).
    pub fn new_with_policy(base: &str, timeout: Duration, allow_remote: bool) -> Self {
        let scheme = if base.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        Client {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(timeout)
                .redirects(0)
                .resolver(crate::netpolicy::PolicyResolver {
                    scheme,
                    allow_remote,
                })
                .build(),
            breaker: None,
            read_timeout_keeps_breaker: false,
        }
    }

    /// Like `new_with_policy`, but with no whole-request timeout: a read that waits longer than `idle` fails instead
    /// (model pulls, NODE-SPEC 4.1: a download can take hours, a stalled one must not hold the model lock; CWE-400).
    pub fn new_with_policy_idle(base: &str, idle: Duration, allow_remote: bool) -> Self {
        let scheme = if base.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        Client {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(30))
                .timeout_read(idle)
                .timeout_write(Duration::from_secs(60))
                .redirects(0)
                .resolver(crate::netpolicy::PolicyResolver {
                    scheme,
                    allow_remote,
                })
                .build(),
            breaker: None,
            read_timeout_keeps_breaker: false,
        }
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        bearer: Option<&str>,
    ) -> Result<ureq::Response, HttpErr> {
        let mut r = self
            .agent
            .request(method, &format!("{}{}", self.base, path));
        if let Some(t) = bearer {
            r = r.set("Authorization", &format!("Bearer {t}"));
        }
        // SECURITY: while the backend is known to be unreachable, fail at once instead of waiting seconds for a name
        // lookup or a connect that cannot succeed (`crate::breaker`; NIST SC-5, CWE-400).
        if self.breaker.as_ref().is_some_and(|b| b.is_open()) {
            return Err(HttpErr::Other(crate::breaker::DOWN.into()));
        }
        let res = match body {
            Some(b) => r.send_json(b),
            None => r.call(),
        };
        if let Some(b) = &self.breaker {
            // A transport error means no answer at all (lookup, connect or header wait failed): open the breaker,
            // unless the NODE-SPEC 10.1 policy refused every address (a configuration or rebinding problem, reported
            // as itself). Any status, an error status included, is an answer from a live backend.
            match &res {
                Err(ureq::Error::Transport(t))
                    if t.to_string().contains(crate::netpolicy::POLICY_REFUSED) => {}
                // A status read that timed out after the connect: the backend is busy, not gone.
                Err(ureq::Error::Transport(t))
                    if self.read_timeout_keeps_breaker && is_read_timeout(t) => {}
                Err(ureq::Error::Transport(_)) => b.trip(),
                _ => b.ok(),
            }
        }
        let res = res.map_err(|e| match e {
            ureq::Error::Status(c, _) => HttpErr::Status(c),
            ureq::Error::Transport(t) if self.read_timeout_keeps_breaker && is_read_timeout(&t) => {
                HttpErr::Other(READ_TIMEOUT.into())
            }
            ureq::Error::Transport(t) => HttpErr::Other(t.to_string()),
        })?;
        // SECURITY: with redirects(0) ureq hands back a 3xx as a normal response. Treat it as an error, so a
        // redirect body is never read as a gateway or Ollama answer and the target is never followed (CWE-601).
        if (300..400).contains(&res.status()) {
            return Err(HttpErr::Status(res.status()));
        }
        Ok(res)
    }

    pub fn json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        bearer: Option<&str>,
    ) -> Result<Value, HttpErr> {
        self.json_limit(method, path, body, bearer, MAX_RESPONSE)
    }

    /// `json` with another answer bound (`limit` bytes; a larger answer is an error, CWE-400).
    pub fn json_limit(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        bearer: Option<&str>,
        limit: u64,
    ) -> Result<Value, HttpErr> {
        let res = self.call(method, path, body, bearer)?;
        let mut buf = Vec::new();
        res.into_reader()
            .take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                // The headers came but the body did not finish in time: the same busy-backend case as above.
                if self.read_timeout_keeps_breaker
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    )
                {
                    HttpErr::Other(READ_TIMEOUT.into())
                } else {
                    HttpErr::Other(e.to_string())
                }
            })?;
        if buf.len() as u64 > limit {
            return Err(HttpErr::Other("response too large".into()));
        }
        if buf.iter().all(|c| c.is_ascii_whitespace()) {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_slice(&buf).map_err(|e| HttpErr::Other(e.to_string()))
    }

    /// GETs `path` as raw bytes (run inputs by reference, NODE-SPEC 3.2); returns (status, body, Retry-After).
    ///
    /// `headers` are extra request headers (session token, grant); `limit` is the most bytes the caller accepts: the
    /// read stops at `limit + 1`, so a caller that gets more knows the server sent too much. `timeout` bounds the
    /// whole request. The body is empty unless the status is 200; Retry-After is "" when absent.
    /// Security: bounded read and a whole-request deadline (CWE-400, CWE-770); the client's TLS settings and pin
    /// apply (CWE-295); redirects are not followed (redirects(0): a 3xx comes back as a status, CWE-601). A transport
    /// error is `HttpErr::Other`; the caller turns it into a fixed text (CWE-209).
    pub fn download(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        limit: u64,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>, String), HttpErr> {
        let mut r = self
            .agent
            .get(&format!("{}{}", self.base, path))
            .timeout(timeout)
            .set("Accept", "application/octet-stream");
        for (k, v) in headers {
            r = r.set(k, v);
        }
        match r.call() {
            Ok(res) if res.status() == 200 => {
                let mut buf = Vec::new();
                // SECURITY: never read more than the signed size plus one byte (CWE-770).
                res.into_reader()
                    .take(limit.saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|e| HttpErr::Other(e.to_string()))?;
                Ok((200, buf, String::new()))
            }
            Ok(res) => Ok((res.status(), Vec::new(), String::new())),
            Err(ureq::Error::Status(c, res)) => Ok((
                c,
                Vec::new(),
                res.header("Retry-After").unwrap_or("").to_string(),
            )),
            Err(ureq::Error::Transport(t)) => Err(HttpErr::Other(t.to_string())),
        }
    }

    /// Calls f per NDJSON line until EOF or f returns false.
    pub fn stream(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        mut f: impl FnMut(Value) -> bool,
    ) -> Result<(), HttpErr> {
        let res = self.call(method, path, body, None)?;
        let mut rd = BufReader::new(res.into_reader());
        let mut line = String::new();
        loop {
            line.clear();
            let n = (&mut rd)
                .take(MAX_RESPONSE)
                .read_line(&mut line)
                .map_err(|e| HttpErr::Other(e.to_string()))?;
            if n == 0 {
                return Ok(());
            }
            let t = line.trim();
            if !t.is_empty() {
                let v: Value =
                    serde_json::from_str(t).map_err(|e| HttpErr::Other(e.to_string()))?;
                if !f(v) {
                    return Ok(());
                }
            }
        }
    }
}
