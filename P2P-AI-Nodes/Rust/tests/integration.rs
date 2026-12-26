//! Integration tests: real Node against mock gateway + mock Ollama (tiny_http). Real Ollama when P2P_REAL_OLLAMA=1.
use ed25519_dalek::{Signer, SigningKey};
use p2pnode::compression::{compress_b64, decompress_b64};
use p2pnode::config;
use p2pnode::crypto::{auth_bytes, base64_encode, envelope_bytes, sha256_hex, verify_signature};
use p2pnode::executor::Executor;
use p2pnode::node::Node;
use p2pnode::ollama::Ollama;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Response, Server};

fn d(c: char) -> String {
    c.to_string().repeat(64)
}

fn reply(req: tiny_http::Request, code: u16, body: String) {
    let h = Header::from_bytes("Content-Type", "application/json").unwrap();
    let _ = req.respond(
        Response::from_string(body)
            .with_status_code(code)
            .with_header(h),
    );
}
fn body_of(req: &mut tiny_http::Request) -> Value {
    let mut s = String::new();
    let _ = req.as_reader().read_to_string(&mut s);
    serde_json::from_str(&s).unwrap_or(json!({}))
}
fn nd(objs: &[Value]) -> String {
    objs.iter().map(|o| format!("{o}\n")).collect()
}

/// Writes an NDJSON answer slowly straight to the socket: `hang` before the first line and `delay` after each line (a
/// slow or loading model). tiny_http's own chunked writer buffers 8 KiB, so the raw writer is used and each line is
/// flushed; the body ends when the connection closes. A failed write (the node closed the stream) ends it early.
fn slow_ndjson(req: tiny_http::Request, lines: Vec<String>, hang: Duration, delay: Duration) {
    use std::io::Write;
    let mut w = req.into_writer();
    std::thread::sleep(hang);
    if w.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n",
    )
    .and_then(|_| w.flush())
    .is_err()
    {
        return;
    }
    for l in lines {
        if w.write_all(l.as_bytes()).and_then(|_| w.flush()).is_err() {
            return;
        }
        std::thread::sleep(delay);
    }
}

/// A backend that ignores the token cap: lines of 100 x's until a write fails (the node closed the connection).
fn endless_ndjson(
    req: tiny_http::Request,
    sent: Arc<std::sync::atomic::AtomicUsize>,
    ended: Arc<std::sync::atomic::AtomicBool>,
) {
    use std::io::Write;
    use std::sync::atomic::Ordering;
    let mut w = req.into_writer();
    let line = format!("{}\n", json!({"response": "x".repeat(100), "done": false}));
    let mut r = w.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n",
    );
    // Bounded, so a node that never stops reading fails the test instead of hanging it.
    while r.is_ok() && sent.load(Ordering::SeqCst) < 100_000 {
        r = w.write_all(line.as_bytes()).and_then(|_| w.flush());
        if r.is_ok() {
            sent.fetch_add(1, Ordering::SeqCst);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    ended.store(r.is_err(), Ordering::SeqCst);
}

/// The streamed mock /api/pull (see `OlState::pull_events`), on its own thread.
fn pull_ndjson(
    req: tiny_http::Request,
    events: Vec<Value>,
    delay: Duration,
    st: Arc<Mutex<OlState>>,
    name: String,
) {
    use std::io::Write;
    let mut w = req.into_writer();
    // Chunked, so the node's reader sees the end of the body as soon as the last line is written (tiny_http keeps
    // the connection open after the raw writer is dropped, so "read until close" would wait for the idle limit).
    if w.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        .and_then(|_| w.flush())
        .is_err()
    {
        return;
    }
    for ev in events {
        if ev["status"] == "success" {
            let mut s = st.lock().unwrap();
            s.installed.insert(name.clone(), d('e'));
            let size = if s.pull_size != 0 { s.pull_size } else { 1000 };
            s.sizes.insert(name.clone(), size);
        }
        let line = match ev["__raw"].as_str() {
            Some(raw) => format!("{raw}\n"),
            None => format!("{ev}\n"),
        };
        let chunk = format!("{:x}\r\n{line}\r\n", line.len());
        if w.write_all(chunk.as_bytes())
            .and_then(|_| w.flush())
            .is_err()
        {
            return; // the node dropped the stream: the download stops
        }
        std::thread::sleep(delay);
    }
    let _ = w.write_all(b"0\r\n\r\n").and_then(|_| w.flush());
}

fn wait_for(f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout waiting for condition");
}

struct OlState {
    installed: HashMap<String, String>,
    /// model name -> /api/tags size in bytes (default 1000)
    sizes: HashMap<String, i64>,
    loaded: BTreeSet<String>,
    requests: Vec<Value>,
    /// NODE-SPEC 11 tests: pause between /api/generate lines, and before the first one.
    chunk_delay: Duration,
    hang: Duration,
    /// NODE-SPEC 4.1 tests: a streamed /api/pull sends `pull_events` (None = just success) with `pull_delay` between
    /// them. Like Ollama, the model (with /api/tags size `pull_size`, 0 = 1000) is installed just before the
    /// "success" line, so a stream the node drops earlier installs nothing. `{"__raw": text}` sends a non-JSON line.
    pull_events: Option<Vec<Value>>,
    pull_delay: Duration,
    pull_size: i64,
    /// Added to the final /api/generate chunk (Ollama's backend timings; NODE-SPEC 3.3 tests).
    timings: Value,
    /// Idle-eval tests (ADR-023): answer a non-empty /api/generate prompt with this status (0 = normal), with these
    /// raw lines instead of the echo, or (`endless`) with lines of 100 x's until the node closes the connection;
    /// `endless_sent` counts those lines and `endless_ended` is set once the node closed it.
    gen_status: u16,
    gen_lines: Option<Vec<String>>,
    endless: bool,
    endless_sent: Arc<std::sync::atomic::AtomicUsize>,
    endless_ended: Arc<std::sync::atomic::AtomicBool>,
    /// /api/embed (NODE-SPEC 3.2 embed tests): by default vector i is [len(input_i), 0.5, -1] padded to `dimensions`
    /// and prompt_eval_count is the number of inputs; `embed_reply` replaces the answer, a non-zero `embed_status`
    /// fails with that status and a body the node must not echo.
    embed_reply: Option<Value>,
    embed_status: u16,
    /// /api/show (NODE-SPEC 3.2 model_info tests): a non-zero `show_status` fails with that status; otherwise a
    /// llama-like record with parts the node must drop (modelfile, template, licence, tokenizer data, a path).
    show_status: u16,
}
struct MockOllama {
    url: String,
    st: Arc<Mutex<OlState>>,
}
impl MockOllama {
    fn new(installed: &[(&str, String)]) -> Self {
        let st = Arc::new(Mutex::new(OlState {
            installed: installed
                .iter()
                .map(|(a, b)| (a.to_string(), b.clone()))
                .collect(),
            loaded: BTreeSet::new(),
            requests: vec![],
            sizes: HashMap::new(),
            chunk_delay: Duration::ZERO,
            hang: Duration::ZERO,
            pull_events: None,
            pull_delay: Duration::ZERO,
            pull_size: 0,
            timings: json!({}),
            gen_status: 0,
            gen_lines: None,
            endless: false,
            endless_sent: Arc::new(Default::default()),
            endless_ended: Arc::new(Default::default()),
            embed_reply: None,
            embed_status: 0,
            show_status: 0,
        }));
        let srv = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", srv.server_addr().to_ip().unwrap());
        let s2 = st.clone();
        std::thread::spawn(move || {
            for mut req in srv.incoming_requests() {
                let path = req.url().to_string();
                let b = body_of(&mut req);
                let mut s = s2.lock().unwrap();
                let out = match path.as_str() {
                    "/api/tags" => json!({"models": s.installed.iter().map(|(n, d)| json!({"name": n, "digest": d, "size": s.sizes.get(n).copied().unwrap_or(1000)})).collect::<Vec<_>>()}).to_string(),
                    "/api/ps" => json!({"models": s.loaded.iter().map(|n| json!({"name": n, "digest": s.installed.get(n), "size": 1000, "size_vram": 500})).collect::<Vec<_>>()}).to_string(),
                    "/api/version" => json!({"version": "mock"}).to_string(),
                    "/api/generate" => {
                        s.requests.push(json!({"path": path, "body": b}));
                        let model = b["model"].as_str().unwrap_or("").to_string();
                        if b["prompt"] == "" {
                            if b["keep_alive"] == 0 {
                                s.loaded.remove(&model);
                            } else {
                                s.loaded.insert(model);
                            }
                            json!({"done": true}).to_string()
                        } else if s.gen_status != 0 {
                            let code = s.gen_status;
                            drop(s);
                            reply(req, code, "{}".into());
                            continue;
                        } else if let Some(lines) = s.gen_lines.clone() {
                            lines.iter().map(|l| format!("{l}\n")).collect()
                        } else if s.endless {
                            let (sent, ended) = (s.endless_sent.clone(), s.endless_ended.clone());
                            drop(s);
                            std::thread::spawn(move || endless_ndjson(req, sent, ended));
                            continue;
                        } else {
                            let text = format!("echo:{}", b["prompt"].as_str().unwrap_or(""));
                            let words: Vec<&str> = text.split(' ').collect();
                            let mut v: Vec<Value> = words.iter().map(|w| json!({"response": format!("{w} "), "done": false})).collect();
                            let mut fin = json!({"response": "", "done": true, "eval_count": words.len()});
                            if let (Some(f), Some(t)) = (fin.as_object_mut(), s.timings.as_object()) {
                                f.extend(t.clone());
                            }
                            v.push(fin);
                            if !s.chunk_delay.is_zero() || !s.hang.is_zero() {
                                // Slow stream on its own thread, so /api/ps and /api/tags still answer meanwhile.
                                let lines: Vec<String> = v.iter().map(|o| format!("{o}\n")).collect();
                                let (hang, delay) = (s.hang, s.chunk_delay);
                                drop(s);
                                std::thread::spawn(move || slow_ndjson(req, lines, hang, delay));
                                continue;
                            }
                            nd(&v)
                        }
                    }
                    "/api/chat" => {
                        if let Some(t) = b["tools"].as_array() {
                            let f = &t[0]["function"]["name"];
                            nd(&[json!({"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": f, "arguments": {"x": 1}}}]}, "done": false}), json!({"done": true, "eval_count": 1})])
                        } else {
                            nd(&[json!({"message": {"content": "hi "}, "done": false}), json!({"message": {"content": "there"}, "done": false}), json!({"done": true, "eval_count": 2})])
                        }
                    }
                    "/api/pull" => {
                        s.requests.push(json!({"path": path, "body": b}));
                        let name = b["model"].as_str().unwrap_or("").to_string();
                        if b["stream"] != true {
                            s.installed.insert(name, d('e'));
                            json!({"status": "success"}).to_string()
                        } else {
                            let events = s.pull_events.clone().unwrap_or_else(|| vec![json!({"status": "success"})]);
                            let (delay, st) = (s.pull_delay, s2.clone());
                            drop(s);
                            std::thread::spawn(move || pull_ndjson(req, events, delay, st, name));
                            continue;
                        }
                    }
                    "/api/embed" => {
                        s.requests.push(json!({"path": path, "body": b}));
                        if s.embed_status != 0 {
                            let code = s.embed_status;
                            drop(s);
                            reply(req, code, json!({"error": "backend failure"}).to_string());
                            continue;
                        }
                        if let Some(r) = s.embed_reply.clone() {
                            r.to_string()
                        } else {
                            let dims = b["dimensions"].as_u64().unwrap_or(3) as usize;
                            let inputs = b["input"].as_array().cloned().unwrap_or_default();
                            let vecs: Vec<Value> = inputs.iter().map(|x| {
                                let mut v = vec![json!(x.as_str().unwrap_or("").len() as f64), json!(0.5), json!(-1.0)];
                                v.resize(dims.max(3), json!(0.0));
                                Value::Array(v)
                            }).collect();
                            json!({"embeddings": vecs, "prompt_eval_count": inputs.len()}).to_string()
                        }
                    }
                    "/api/show" => {
                        s.requests.push(json!({"path": path, "body": b}));
                        if s.show_status != 0 {
                            let code = s.show_status;
                            drop(s);
                            reply(req, code, json!({"error": "backend failure"}).to_string());
                            continue;
                        }
                        json!({"modelfile": "FROM /home/user/.ollama/blobs/x", "template": "{{ .Prompt }}",
                            "parameters": "stop x", "license": "text",
                            "details": {"format": "gguf", "family": "llama", "families": ["llama"],
                                "parameter_size": "1.2B", "quantization_level": "Q8_0", "parent_model": "/tmp/x"},
                            "model_info": {"general.architecture": "llama", "general.parameter_count": 1235814432u64,
                                "llama.context_length": 131072, "llama.embedding_length": 2048,
                                "tokenizer.ggml.tokens": ["a", "b"], "general.basename": "<b>x</b>"},
                            "capabilities": ["completion", "tools", "admin"]}).to_string()
                    }
                    "/api/delete" => {
                        s.requests.push(json!({"path": path, "body": b}));
                        let name = b["model"].as_str().unwrap_or("").to_string();
                        s.installed.remove(&name);
                        s.sizes.remove(&name);
                        "{}".to_string()
                    }
                    _ => {
                        drop(s);
                        reply(req, 404, "{}".into());
                        continue;
                    }
                };
                drop(s);
                reply(req, 200, out);
            }
        });
        MockOllama { url, st }
    }
    fn set_loaded(&self, names: &[&str]) {
        self.st
            .lock()
            .unwrap()
            .loaded
            .extend(names.iter().map(|s| s.to_string()));
    }
    fn loaded(&self) -> Vec<String> {
        self.st.lock().unwrap().loaded.iter().cloned().collect()
    }
}

#[derive(Default)]
struct GwState {
    gateway_id_rep: String,
    token: String,
    queue: Vec<Value>,
    heartbeats: Vec<Value>,
    events: HashMap<String, Vec<Value>>,
    results: HashMap<String, Value>,
    // NODE-SPEC 11 retry tests: answer the next N terminal events / command results with fail_status.
    fail_terminal: usize,
    fail_results: usize,
    fail_status: u16,
    terminal_attempts: HashMap<String, usize>,
    result_attempts: HashMap<String, usize>,
    caps: Value,
    // Run inputs by reference (GET /v1/node/files/{id}): files by id, the one grant that may read them, statuses to
    // answer first (each once, with Retry-After 1), and every authorised request as (file id, grant header).
    files: HashMap<String, Vec<u8>>,
    file_grant: String,
    file_status: Vec<u16>,
    file_requests: Vec<(String, String)>,
    auth_ok: bool,
    cn: Vec<u8>,
    sn: Vec<u8>,
    npub: Vec<u8>,
    // Instant pickup (NODE-SPEC 4): with hold set, a heartbeat that asks for wait_ms is answered with held: true after
    // hold_delay, on its own thread so the mock keeps serving events and results meanwhile.
    hold: bool,
    hold_delay: Duration,
}
struct MockGateway {
    url: String,
    key: SigningKey,
    st: Arc<Mutex<GwState>>,
}
#[derive(Default)]
struct EnvOpts {
    issued: i64,
    expires: i64,
    key: Option<SigningKey>,
    gid: Option<&'static str>,
}
fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut v);
    v
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

impl MockGateway {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&rand_bytes(32).try_into().unwrap());
        let st = Arc::new(Mutex::new(GwState {
            gateway_id_rep: "gw-1".into(),
            fail_status: 503,
            ..Default::default()
        }));
        let srv = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", srv.server_addr().to_ip().unwrap());
        let s2 = st.clone();
        std::thread::spawn(move || {
            for mut req in srv.incoming_requests() {
                let path = req.url().to_string();
                let auth = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Authorization"))
                    .map(|h| h.value.to_string())
                    .unwrap_or_default();
                if let Some(fid) = path.strip_prefix("/v1/node/files/") {
                    let grant = req
                        .headers()
                        .iter()
                        .find(|h| h.field.equiv("X-P2P-Grant"))
                        .map(|h| h.value.to_string())
                        .unwrap_or_default();
                    let mut g = s2.lock().unwrap();
                    if auth != format!("Bearer {}", g.token) {
                        drop(g);
                        reply(req, 401, "{}".into());
                        continue;
                    }
                    g.file_requests.push((fid.to_string(), grant.clone()));
                    let resp = if !g.file_status.is_empty() {
                        let st = g.file_status.remove(0);
                        Response::from_data(vec![])
                            .with_status_code(st)
                            .with_header(Header::from_bytes("Retry-After", "1").unwrap())
                    } else if grant != g.file_grant {
                        Response::from_data(b"{}".to_vec()).with_status_code(403)
                    } else if let Some(data) = g.files.get(fid) {
                        Response::from_data(data.clone()).with_status_code(200)
                    } else {
                        Response::from_data(b"{}".to_vec()).with_status_code(404)
                    };
                    drop(g);
                    let _ = req.respond(resp);
                    continue;
                }
                let b = body_of(&mut req);
                let mut g = s2.lock().unwrap();
                let wants_hold = b["wait_ms"].as_u64().is_some_and(|w| w > 0);
                if path == "/v1/node/heartbeat"
                    && g.hold
                    && wants_hold
                    && auth == format!("Bearer {}", g.token)
                {
                    g.heartbeats.push(b);
                    let delay = g.hold_delay;
                    drop(g);
                    let s3 = s2.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(delay);
                        let q = std::mem::take(&mut s3.lock().unwrap().queue);
                        reply(req, 200, json!({"commands": q, "held": true}).to_string());
                    });
                    continue;
                }
                let (code, out) = match path.as_str() {
                    "/v1/node/hello" => {
                        g.sn = rand_bytes(32);
                        g.cn = hex::decode(b["client_nonce_hex"].as_str().unwrap_or(""))
                            .unwrap_or_default();
                        g.npub =
                            hex::decode(b["identity"]["public_key_hex"].as_str().unwrap_or(""))
                                .unwrap_or_default();
                        (
                            200,
                            json!({"gateway_id": g.gateway_id_rep, "server_nonce_hex": hx(&g.sn)}),
                        )
                    }
                    "/v1/node/auth" => {
                        let sig = hex::decode(b["signature_hex"].as_str().unwrap_or(""))
                            .unwrap_or_default();
                        g.auth_ok =
                            verify_signature(&g.npub, &auth_bytes(&g.cn, &g.sn, "gw-1"), &sig);
                        if g.auth_ok {
                            g.token = hx(&rand_bytes(16));
                            (200, json!({"session_token": g.token}))
                        } else {
                            (401, json!({}))
                        }
                    }
                    _ if auth != format!("Bearer {}", g.token) => (401, json!({})),
                    "/v1/node/capabilities" => {
                        g.caps = b;
                        (200, json!({}))
                    }
                    "/v1/node/heartbeat" => {
                        g.heartbeats.push(b);
                        let q = std::mem::take(&mut g.queue);
                        (200, json!({"commands": q}))
                    }
                    "/v1/node/events" => {
                        let id = b["job_id"].as_str().unwrap_or("").to_string();
                        let t = b["event"]["type"].as_str().unwrap_or("");
                        if t == "completed" || t == "error" {
                            *g.terminal_attempts.entry(id.clone()).or_default() += 1;
                        }
                        if (t == "completed" || t == "error") && g.fail_terminal > 0 {
                            g.fail_terminal -= 1;
                            (g.fail_status, json!({}))
                        } else {
                            g.events.entry(id).or_default().push(b["event"].clone());
                            (200, json!({}))
                        }
                    }
                    "/v1/node/command_result" => {
                        let id = b["command_id"].as_str().unwrap_or("").to_string();
                        *g.result_attempts.entry(id.clone()).or_default() += 1;
                        if g.fail_results > 0 {
                            g.fail_results -= 1;
                            (g.fail_status, json!({}))
                        } else {
                            g.results.insert(id, b);
                            (200, json!({}))
                        }
                    }
                    _ => (404, json!({})),
                };
                drop(g);
                reply(req, code, out.to_string());
            }
        });
        MockGateway { url, key, st }
    }
    fn pub_hex(&self) -> String {
        hx(self.key.verifying_key().as_bytes())
    }
    fn envelope(&self, cmd: &Value, o: EnvOpts) -> Value {
        let issued = if o.issued == 0 { now() } else { o.issued };
        let expires = if o.expires == 0 {
            issued + 60
        } else {
            o.expires
        };
        let gid = o.gid.unwrap_or("gw-1");
        let nonce = rand_bytes(16);
        let payload = cmd.to_string().into_bytes();
        let key = o.key.as_ref().unwrap_or(&self.key);
        let sig = key
            .sign(&envelope_bytes(gid, issued, expires, &nonce, &payload))
            .to_bytes();
        json!({"payload_b64": base64_encode(&payload), "signature_hex": hx(&sig), "gateway_id": gid, "issued_at_unix": issued,
            "expires_at_unix": expires, "nonce_hex": hx(&nonce), "command_id": cmd["command_id"]})
    }
    fn send(&self, cmd: Value, o: EnvOpts) {
        let e = self.envelope(&cmd, o);
        self.st.lock().unwrap().queue.push(e);
    }
    fn result(&self, id: &str) -> Value {
        self.st
            .lock()
            .unwrap()
            .results
            .get(id)
            .cloned()
            .unwrap_or(Value::Null)
    }
    fn events(&self, id: &str) -> Vec<Value> {
        self.st
            .lock()
            .unwrap()
            .events
            .get(id)
            .cloned()
            .unwrap_or_default()
    }
}

fn cmd(id: &str, typ: &str, body: Value) -> Value {
    json!({"command_id": id, "type": typ, typ: body})
}
fn done(ev: &[Value]) -> bool {
    ev.iter()
        .any(|e| e["type"] == "completed" || e["type"] == "error")
}
fn tokens(ev: &[Value]) -> String {
    ev.iter().filter_map(|e| e["token"].as_str()).collect()
}
fn emsg(r: &Value) -> String {
    r["error"]["message"].as_str().unwrap_or("").to_string()
}
fn ecode(r: &Value) -> String {
    r["error"]["code"].as_str().unwrap_or("").to_string()
}

/// Turns the host GPU probe off once, before any test builds a Node, so no test depends on the machine's GPU.
/// The Go, C++ and TypeScript tests do the same, Python passes `"gpus": []`, and CI sets the variable for every
/// job. Without it, `register_and_capabilities` failed on a Windows PC with a GPU (smaller recommended models).
/// Every Node in this file is built from `cfg_json`, so the variable is set before the first `detect()` runs.
/// std's environment lock orders this write against the other test threads' reads.
fn no_host_gpu_probe() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("P2P_NODE_GPU_PROBE", "0"));
}

fn cfg_json(gw: &MockGateway, ol: &MockOllama) -> Value {
    no_host_gpu_probe();
    let key = std::env::temp_dir().join(format!(
        "p2pnode-rust-test-{}-{}",
        std::process::id(),
        hx(&rand_bytes(4))
    ));
    json!({"node_name": "t", "gateway_url": gw.url, "gateway_id": "gw-1", "gateway_public_key_hex": gw.pub_hex(), "identity_key_file": key,
        "ollama_url": ol.url, "status_listen": "", "hardware": {"cpu_cores": 4, "ram_gb": 16}, "compress_min_bytes": 16,
        // cpu_util_pct() samples the real /proc/loadavg (capped at 100) and the policy rejects only when it is
        // strictly greater than this limit, so 100 keeps a busy CI runner from tripping the overload guard.
        // The overload rule itself stays covered by the "infer cpu overloaded" vector in spec/vectors.json (unit.rs).
        "max_cpu_util_pct": 100, "max_ram_util_pct": 100})
}

fn setup() -> (MockGateway, MockOllama, Node) {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[
        ("llama3.2:1b", d('1')),
        ("llama3.2:3b", d('2')),
        ("qwen2.5:7b", d('3')),
        ("random-model:1", d('f')),
    ]);
    let n = Node::new(config::parse(&cfg_json(&gw, &ol).to_string()).unwrap()).unwrap();
    (gw, ol, n)
}

/// GET /status on the loopback status server returns the full status (the same keys as the other nodes), with
/// `hardware.gpus` as a list of {vendor, model, vram_gb, backend}; unknown paths are 404.
#[test]
fn status_server_full_status_and_gpu_list() {
    use std::io::{Read, Write};
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    // Reserve a free loopback port, then let the node bind it.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut c = cfg_json(&gw, &ol);
    c["status_listen"] = json!(format!("127.0.0.1:{port}"));
    c["hardware"]["gpus"] = json!([{"vendor": "nvidia", "model": "Test GPU", "vram_gb": 8.0}]);
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    assert_eq!(n.run(true), 0);
    let get = |path: &str| -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        // Two writes on purpose: the server must read the whole request, not just the first segment.
        s.write_all(format!("GET {path} HTTP/1.1\r\n").as_bytes())
            .unwrap();
        s.write_all(b"Host: 127.0.0.1\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let resp = get("/status");
    let missing = get("/statusx");
    // Stop only after both requests: once stopped, the listener closes and new connections are reset.
    n.stop_handle()
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let body: Value = serde_json::from_str(resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    for k in [
        "peer_id",
        "mode",
        "registered",
        "version",
        "hardware",
        "loaded",
        "counters",
        "active_jobs",
    ] {
        assert!(body.get(k).is_some(), "missing {k}: {body}");
    }
    assert_eq!(body["registered"], true);
    assert_eq!(
        body["hardware"]["gpus"],
        json!([{"vendor": "nvidia", "model": "Test GPU", "vram_gb": 8.0, "backend": "cuda"}])
    );
}

fn clear_loaded(ol: &MockOllama) {
    ol.st.lock().unwrap().loaded.clear();
}

/// Docker recovery stage: the provider Ollama restarted, nothing is loaded; with auto_load the
/// node loads its allowed, installed model again by itself.
#[test]
fn auto_load_recovers_after_ollama_restart() {
    let (gw, ol, _) = setup();
    let mut c = cfg_json(&gw, &ol);
    c["auto_load"] = json!(true);
    c["allowed_models"] = json!(["not-installed:1", "llama3.2:3b"]);
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    n.cycle().unwrap();
    n.wait_jobs();
    assert_eq!(ol.loaded(), vec!["llama3.2:3b".to_string()]);
    clear_loaded(&ol);
    n.cycle().unwrap();
    n.wait_jobs();
    assert_eq!(ol.loaded(), vec!["llama3.2:3b".to_string()]);
}

#[test]
fn auto_load_off_by_default_and_never_pulls() {
    let (gw, ol, n) = setup();
    assert!(!n.cfg.auto_load);
    n.cycle().unwrap();
    n.wait_jobs();
    assert!(ol.loaded().is_empty());
    let mut c = cfg_json(&gw, &ol);
    c["auto_load"] = json!(true);
    c["allow_pull"] = json!(true);
    c["allowed_models"] = json!(["evil-model:1"]);
    let n2 = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    n2.cycle().unwrap();
    n2.wait_jobs();
    assert!(ol.loaded().is_empty());
    assert!(!ol.st.lock().unwrap().installed.contains_key("evil-model:1"));
    c["auto_load"] = json!("yes");
    assert!(config::parse(&c.to_string()).is_err());
}

#[test]
fn auto_load_skipped_without_model_slots() {
    let (gw, ol, _) = setup();
    let mut c = cfg_json(&gw, &ol);
    c["auto_load"] = json!(true);
    c["max_loaded_models"] = json!(0);
    c["allowed_models"] = json!(["llama3.2:1b"]);
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    n.cycle().unwrap();
    n.wait_jobs();
    assert!(ol.loaded().is_empty());
}

#[test]
fn register_and_capabilities() {
    let (gw, _ol, n) = setup();
    n.cycle().unwrap();
    let g = gw.st.lock().unwrap();
    assert!(g.auth_ok);
    assert_eq!(g.caps["peer_id"], n.ident.peer_id.as_str());
    assert_eq!(g.caps["max_loaded_models"], 2);
    assert_eq!(g.caps["serve_public_network"], false);
    assert_eq!(g.caps["serve_master"], false); // ADR-037: master work is opt-in
    assert_eq!(
        g.caps["recommended_models"],
        json!(["llama3.1:8b", "llama3.2:3b"])
    );
    assert_eq!(g.heartbeats.len(), 1);
}

/// A shared host Ollama may hold other models: the node reports only the ones it serves (CWE-200).
#[test]
fn models_this_node_does_not_serve_are_not_reported() {
    let (gw, ol, n) = setup();
    ol.set_loaded(&["llama3.2:1b", "random-model:1"]);
    n.cycle().unwrap();
    let names = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_string())
            .collect()
    };
    {
        // allowed_models is empty: the default catalog decides, as for the policy.
        let g = gw.st.lock().unwrap();
        assert_eq!(names(&g.caps["loaded"]), vec!["llama3.2:1b"]);
        let models = g.caps["models"].as_array().unwrap();
        assert!(!models.contains(&json!("random-model:1")));
        assert!(models.contains(&json!("llama3.2:3b")));
        assert_eq!(
            names(&g.heartbeats.last().unwrap()["status"]["loaded"]),
            vec!["llama3.2:1b"]
        );
    }
    let mut c = cfg_json(&gw, &ol);
    c["allowed_models"] = json!(["random-model:1"]);
    c["identity_key_file"] = json!(format!("{}-2", c["identity_key_file"].as_str().unwrap()));
    let n2 = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    let caps = n2.capabilities();
    assert_eq!(names(&caps["loaded"]), vec!["random-model:1"]);
    assert_eq!(caps["models"], json!(["random-model:1"]));
}

#[test]
fn gateway_identity_mismatch() {
    let (gw, _ol, n) = setup();
    gw.st.lock().unwrap().gateway_id_rep = "evil".into();
    assert!(n.register().is_err());
}

#[test]
fn load_cap_and_unload() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    for (id, name, dg) in [
        ("l1", "llama3.2:1b", d('1')),
        ("l2", "llama3.2:3b", d('2')),
        ("l3", "qwen2.5:7b", d('3')),
    ] {
        gw.send(
            cmd(
                id,
                "load_model",
                json!({"model": {"name": name, "digest": dg}}),
            ),
            EnvOpts::default(),
        );
    }
    n.cycle().unwrap();
    assert_eq!(gw.result("l1")["ok"], true);
    assert_eq!(gw.result("l2")["ok"], true);
    assert_ne!(gw.result("l3")["ok"], true);
    assert_eq!(emsg(&gw.result("l3")), "too_many_models");
    assert_eq!(ol.loaded(), vec!["llama3.2:1b", "llama3.2:3b"]);
    gw.send(
        cmd("u1", "unload_model", json!({"digest": d('1')})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    assert_eq!(gw.result("u1")["ok"], true);
    assert_eq!(ol.loaded(), vec!["llama3.2:3b"]);
}

#[test]
fn allowlist_denied() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    gw.send(
        cmd(
            "x",
            "load_model",
            json!({"model": {"name": "random-model:1", "digest": d('f')}}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    assert_eq!(ecode(&gw.result("x")), "permission_denied");
    assert!(ol.loaded().is_empty());
}

#[test]
fn bad_envelopes_and_replay() {
    let (gw, _ol, n) = setup();
    n.cycle().unwrap();
    let other = SigningKey::from_bytes(&rand_bytes(32).try_into().unwrap());
    gw.send(
        cmd("e1", "health_check", json!({})),
        EnvOpts {
            issued: 1,
            expires: 2,
            ..Default::default()
        },
    );
    gw.send(
        cmd("e2", "health_check", json!({})),
        EnvOpts {
            gid: Some("other"),
            ..Default::default()
        },
    );
    gw.send(
        cmd("e3", "health_check", json!({})),
        EnvOpts {
            key: Some(other),
            ..Default::default()
        },
    );
    n.cycle().unwrap();
    for k in ["e1", "e2", "e3"] {
        let r = gw.result(k);
        assert!(!r.is_null() && r["ok"] != true, "{k} accepted: {r}");
    }
    gw.send(cmd("ok", "health_check", json!({})), EnvOpts::default());
    let e = gw.envelope(&cmd("r", "health_check", json!({})), EnvOpts::default());
    gw.st.lock().unwrap().queue.extend([e.clone(), e]);
    n.cycle().unwrap();
    assert_eq!(gw.result("ok")["ok"], true);
    assert_eq!(ecode(&gw.result("r")), "replay");
}

#[test]
fn unknown_command_rejected() {
    let (gw, _ol, n) = setup();
    n.cycle().unwrap();
    gw.send(
        cmd("sh", "exec_shell", json!({"cmd": "calc"})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    assert_eq!(ecode(&gw.result("sh")), "invalid_argument");
}

#[test]
fn inference_compressed_with_files() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    gw.send(
        cmd("r1", "run_inference", json!({"job_id": "j1", "model_digest": d('1'), "prompt_gzip_b64": compress_b64("hello world ".repeat(10).as_bytes()),
            "options": {"max_tokens": 64, "temperature": 0.1, "context_tokens": 512},
            "files": [{"name": "f.txt", "gzip_b64": compress_b64(b"FILEBODY"), "sha256": sha256_hex(b"FILEBODY")}]})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("j1")));
    let ev = gw.events("j1");
    assert_eq!(ev[0]["type"], "queued");
    let text = tokens(&ev);
    let last = ev.last().unwrap();
    assert_eq!(last["type"], "completed", "{last}");
    assert!(text.contains("FILEBODY") && text.contains("hello"));
    let back = decompress_b64(last["result_gzip_b64"].as_str().unwrap(), 1 << 20).unwrap();
    assert_eq!(String::from_utf8(back.clone()).unwrap(), text);
    assert_eq!(last["result_sha256"], sha256_hex(&back).as_str());
    let reqs = ol.st.lock().unwrap().requests.clone();
    let opts = reqs.iter().find(|r| r["body"]["prompt"] != "").unwrap()["body"]["options"].clone();
    assert_eq!(
        opts,
        json!({"num_predict": 64, "temperature": 0.1, "num_ctx": 512})
    );
}

/// NODE-SPEC 3.3: Ollama's backend timings reach the gateway in the completed event, checked (CWE-20).
#[test]
fn completed_event_carries_backend_timings() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    let run = |job: &str, body: Value| -> Value {
        let mut b = json!({"job_id": job, "model_digest": d('1')});
        b.as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        gw.send(
            cmd(&format!("c-{job}"), "run_inference", b),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        wait_for(|| done(&gw.events(job)));
        let last = gw.events(job).last().unwrap().clone();
        assert_eq!(last["type"], "completed", "{last}");
        last
    };
    let picked = |ev: &Value| -> Value {
        let m: serde_json::Map<String, Value> =
            ["load_duration", "prompt_eval_duration", "eval_duration"]
                .iter()
                .filter_map(|f| ev.get(*f).map(|v| (f.to_string(), v.clone())))
                .collect();
        Value::Object(m)
    };
    let good = json!({"load_duration": 1500000, "prompt_eval_duration": 2500000, "eval_duration": 3500000});
    ol.st.lock().unwrap().timings = good.clone();
    assert_eq!(picked(&run("jtime", json!({"prompt": "a b"}))), good);
    // The prompt token count and the reason "length" travel with it; any other reason does not.
    ol.st.lock().unwrap().timings = json!({"prompt_eval_count": 7, "done_reason": "length"});
    let long = run("jlength", json!({"prompt": "a b"}));
    assert_eq!(long["prompt_eval_count"], 7);
    assert_eq!(long["done_reason"], "length");
    ol.st.lock().unwrap().timings =
        json!({"prompt_eval_count": 1_000_000_001u64, "done_reason": "<b>x</b>"});
    let odd = run("jodd", json!({"prompt": "a b"}));
    assert!(odd["prompt_eval_count"].is_null() && odd["done_reason"].is_null());
    // Hostile or broken backend numbers are left out; the job itself still completes.
    ol.st.lock().unwrap().timings =
        json!({"load_duration": -5, "prompt_eval_duration": "soon", "eval_duration": 0.5});
    assert_eq!(picked(&run("jbad", json!({"prompt": "a b"}))), json!({}));
    // The output-token cap stops the stream before Ollama's final chunk: no timings are sent.
    ol.st.lock().unwrap().timings = good;
    let long = (0..40)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let capped = run(
        "jcap",
        json!({"prompt": long, "options": {"max_tokens": 3}}),
    );
    assert_eq!(picked(&capped), json!({}));
    assert_eq!(capped["done_reason"], "length"); // the node itself cut the answer
}

/// serve_public_network (default false): a command with origin `public_network` is refused with origin_denied,
/// also with an error event for inference; other origins and health checks are unaffected; opted in, it is served.
#[test]
fn public_network_origin_refused_unless_opted_in() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    let pn = |id: &str, job: &str, origin: &str| {
        cmd(
            id,
            "run_inference",
            json!({"job_id": job, "model_digest": d('1'), "prompt": "a b", "origin": origin}),
        )
    };
    gw.send(pn("pn1", "jpn1", "public_network"), EnvOpts::default());
    n.cycle().unwrap();
    let r = gw.result("pn1");
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["message"], "origin_denied");
    assert_eq!(r["error"]["code"], "permission_denied");
    wait_for(|| gw.events("jpn1").iter().any(|e| e["type"] == "error"));
    gw.send(pn("pn3", "jpn3", "owner"), EnvOpts::default());
    gw.send(
        cmd("pn4", "health_check", json!({"origin": "public_network"})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("jpn3")));
    assert_eq!(gw.events("jpn3").last().unwrap()["type"], "completed");
    assert_eq!(gw.result("pn4")["ok"], true);
}

#[test]
fn public_network_origin_served_when_opted_in() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let mut j = cfg_json(&gw, &ol);
    j["serve_public_network"] = json!(true);
    let n = Node::new(config::parse(&j.to_string()).unwrap()).unwrap();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    gw.send(
        cmd("pn2", "run_inference", json!({"job_id": "jpn2", "model_digest": d('1'), "prompt": "a b", "origin": "public_network"})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("jpn2")));
    assert_eq!(gw.events("jpn2").last().unwrap()["type"], "completed");
}

/// ADR-032 phase 2: serve_master (default false) gates origin "master"; a public opt-in is not a master opt-in.
#[test]
fn master_origin_refused_when_opted_out() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let mut j = cfg_json(&gw, &ol);
    assert!(!config::parse(&j.to_string()).unwrap().serve_master);
    j["serve_master"] = json!("false");
    assert!(config::parse(&j.to_string()).is_err());
    j["serve_master"] = json!(true);
    assert!(config::parse(&j.to_string()).unwrap().serve_master);
    j.as_object_mut().unwrap().remove("serve_master"); // the default refuses
    j["serve_public_network"] = json!(true);
    let n = Node::new(config::parse(&j.to_string()).unwrap()).unwrap();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    gw.send(
        cmd(
            "m1",
            "run_inference",
            json!({"job_id": "jm1", "model_digest": d('1'), "prompt": "a b", "origin": "master"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    let r = gw.result("m1");
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["message"], "origin_denied");
}

#[test]
fn serve_public_network_config_is_strict() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let mut j = cfg_json(&gw, &ol);
    assert!(!config::parse(&j.to_string()).unwrap().serve_public_network);
    j["serve_public_network"] = json!("true");
    assert!(config::parse(&j.to_string()).is_err());
}

/// NODE-SPEC 7: num_predict is always sent (the node's limit when none is given), a bad max_tokens never reaches
/// Ollama, and the node stops reading at the cap when the backend ignores num_predict.
#[test]
fn output_token_cap() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    let long = (0..40)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    gw.send(cmd("c1", "run_inference", json!({"job_id": "jcap", "model_digest": d('1'), "prompt": long, "options": {"max_tokens": 3}})), EnvOpts::default());
    gw.send(
        cmd(
            "c2",
            "run_inference",
            json!({"job_id": "jdef", "model_digest": d('1'), "prompt": "a b"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("jcap")) && done(&gw.events("jdef")));
    // Second round: max_concurrent_jobs is 2, so a third job sent at once could be refused as resource_exhausted.
    gw.send(
        cmd(
            "c3",
            "run_inference",
            json!({"job_id": "jbad", "model_digest": d('1'), "prompt": "a b", "options": {"max_tokens": -1}}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("jbad")));
    let ev = gw.events("jcap");
    let last = ev.last().unwrap();
    assert_eq!(last["type"], "completed", "{last}");
    assert_eq!(last["tokens"], 3);
    assert_eq!(tokens(&ev), "echo:w0 w1 w2 "); // the mock prefixes "echo:"
    assert_eq!(ecode(gw.events("jbad").last().unwrap()), "invalid_argument");
    let reqs = ol.st.lock().unwrap().requests.clone();
    let np = |p: &str| -> Vec<Value> {
        reqs.iter()
            .filter(|r| r["body"]["prompt"] == p)
            .map(|r| r["body"]["options"]["num_predict"].clone())
            .collect()
    };
    assert_eq!(np(&long), vec![json!(3)]);
    assert_eq!(np("a b"), vec![json!(4096)]); // one request only: the -1 job never reached Ollama
}

#[test]
fn tool_calls_and_chat() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    gw.send(cmd("t1", "run_inference", json!({"job_id": "jt", "model_digest": d('1'), "prompt": "", "messages": [{"role": "user", "content": "w?"}],
        "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {}}}]})), EnvOpts::default());
    gw.send(cmd("t2", "run_inference", json!({"job_id": "jc", "model_digest": d('1'), "prompt": "", "messages": [{"role": "user", "content": "hi"}]})), EnvOpts::default());
    n.cycle().unwrap();
    wait_for(|| done(&gw.events("jt")) && done(&gw.events("jc")));
    let found = gw
        .events("jt")
        .iter()
        .any(|e| e["tool_calls"][0]["function"]["name"] == "get_weather");
    assert!(found);
    assert_eq!(tokens(&gw.events("jc")), "hi there");
}

#[test]
fn inference_policy_and_bomb() {
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    gw.send(
        cmd(
            "n1",
            "run_inference",
            json!({"job_id": "jn", "model_digest": d('1'), "prompt": "x"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    gw.send(cmd("n2", "run_inference", json!({"job_id": "jctx", "model_digest": d('1'), "prompt": "x", "options": {"context_tokens": 1e6}})), EnvOpts::default());
    gw.send(cmd("n3", "run_inference", json!({"job_id": "jbomb", "model_digest": d('1'), "prompt_gzip_b64": compress_b64(&vec![0u8; 20_000_000])})), EnvOpts::default());
    n.cycle().unwrap();
    assert_eq!(emsg(&gw.result("n1")), "not_loaded");
    assert_eq!(emsg(&gw.result("n2")), "context_too_large");
    wait_for(|| done(&gw.events("jbomb")));
    assert_eq!(
        gw.events("jbomb").last().unwrap()["error"]["code"],
        "invalid_argument"
    );
}

#[test]
fn concurrency_limit_and_cancel() {
    let (gw, ol, _n) = setup();
    let mut c = config::parse(&cfg_json(&gw, &ol).to_string()).unwrap();
    c.max_concurrent_jobs = 1;
    let ex = Executor::new(c, Arc::new(Ollama::new(&ol.url)), Box::new(|_, _| {}));
    assert!(ex.admit("a").is_none());
    assert_eq!(ex.admit("b"), Some("resource_exhausted"));
    ex.cancel("a");
    assert!(ex.is_cancelled("a"));
}

#[test]
fn reconcile_hard_cap() {
    let (gw, ol, n) = setup();
    ol.set_loaded(&["llama3.2:1b", "llama3.2:3b", "qwen2.5:7b"]);
    n.cycle().unwrap();
    assert!(ol.loaded().len() <= 2);
    assert!(gw.st.lock().unwrap().heartbeats[0]["status"]
        .get("active_jobs")
        .is_some());
}

#[test]
fn reregister_after_401() {
    let (gw, _ol, n) = setup();
    n.cycle().unwrap();
    gw.st.lock().unwrap().token = "changed".into();
    assert!(n.cycle().is_err() && !n.registered());
    n.cycle().unwrap();
    assert!(n.registered());
}

#[test]
fn run_once_exit_codes() {
    let (gw, ol, n) = setup();
    assert_eq!(n.run(true), 0);
    let mut v = cfg_json(&gw, &ol);
    v["gateway_url"] = json!("http://127.0.0.1:1");
    let n2 = Node::new(config::parse(&v.to_string()).unwrap()).unwrap();
    assert_eq!(n2.run(true), 1);
}

#[test]
fn real_ollama_opt_in() {
    if std::env::var("P2P_REAL_OLLAMA").is_err() {
        eprintln!("skipped: set P2P_REAL_OLLAMA=1");
        return;
    }
    let o = Ollama::new("http://127.0.0.1:11434");
    assert!(o.alive());
    for t in o.tags().unwrap() {
        assert_eq!(t.digest.len(), 64);
    }
}

#[test]
fn http_client_never_follows_redirects() {
    // SECURITY: a 3xx from the gateway or Ollama is an error and the Location is never fetched, so signed requests
    // and prompts can't be bounced to another host (CWE-601). The target counts how often it is hit.
    use p2pnode::http::{Client, HttpErr};
    let hits = Arc::new(Mutex::new(0u32));
    let target = Server::http("127.0.0.1:0").unwrap();
    let target_url = format!("http://{}", target.server_addr().to_ip().unwrap());
    let h2 = hits.clone();
    std::thread::spawn(move || {
        for req in target.incoming_requests() {
            *h2.lock().unwrap() += 1;
            reply(req, 200, r#"{"ok":true}"#.into());
        }
    });
    let redir = Server::http("127.0.0.1:0").unwrap();
    let redir_url = format!("http://{}", redir.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for req in redir.incoming_requests() {
            let loc = Header::from_bytes("Location", format!("{target_url}/stolen")).unwrap();
            let _ = req.respond(
                Response::from_string("")
                    .with_status_code(302)
                    .with_header(loc),
            );
        }
    });
    let c = Client::new(&redir_url, Duration::from_secs(5));
    assert!(matches!(
        c.json(
            "POST",
            "/v1/nodes/register",
            Some(&json!({"a": 1})),
            Some("tok")
        ),
        Err(HttpErr::Status(302))
    ));
    assert!(matches!(
        c.stream("POST", "/api/generate", Some(&json!({})), |_| true),
        Err(HttpErr::Status(302))
    ));
    let p = Client::new_with_policy(&redir_url, Duration::from_secs(5), false);
    assert!(matches!(
        p.json("GET", "/api/tags", None, None),
        Err(HttpErr::Status(302))
    ));
    assert_eq!(*hits.lock().unwrap(), 0);
}

/// NODE-SPEC 4 resource admission: a model that can't fit in free RAM + VRAM, or any new load or job while RAM use is
/// above the limit, is refused with resource_exhausted before Ollama is asked to do anything.
#[test]
fn resource_admission_refuses_overcommit() {
    if p2pnode::mem::ram_status(16 << 30).1 < 0 {
        eprintln!("skipped: no RAM reading on this host");
        return;
    }
    let (gw, ol, n) = setup();
    n.cycle().unwrap();
    // 4 PiB: larger than any test machine's free memory.
    ol.st
        .lock()
        .unwrap()
        .sizes
        .insert("qwen2.5:7b".into(), 1 << 52);
    let load = |id: &str, name: &str, c: char| {
        gw.send(
            cmd(
                id,
                "load_model",
                json!({"model": {"name": name, "digest": d(c)}}),
            ),
            EnvOpts::default(),
        )
    };
    load("big", "qwen2.5:7b", '3');
    load("fits", "llama3.2:1b", '1');
    n.cycle().unwrap();
    wait_for(|| !gw.result("big").is_null() && !gw.result("fits").is_null());
    assert_eq!(
        gw.result("big")["error"],
        json!({"code": "resource_exhausted", "message": "insufficient_memory"})
    );
    assert_eq!(gw.result("fits")["ok"], true);
    assert_eq!(ol.loaded(), vec!["llama3.2:1b".to_string()]); // the big model never reached Ollama
                                                              // A second node on the same Ollama with a 1 % RAM limit (below any real reading): no new load and no job.
    let mut c = cfg_json(&gw, &ol);
    c["max_ram_util_pct"] = json!(1);
    let n2 = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    n2.cycle().unwrap();
    load("hot", "llama3.2:3b", '2');
    gw.send(
        cmd(
            "job",
            "run_inference",
            json!({"job_id": "jram", "model_digest": d('1'), "prompt": "a b"}),
        ),
        EnvOpts::default(),
    );
    load("again", "llama3.2:1b", '1'); // already loaded: a no-op, allowed
    n2.cycle().unwrap();
    wait_for(|| {
        ["hot", "job", "again"]
            .iter()
            .all(|k| !gw.result(k).is_null())
    });
    let overloaded = json!({"code": "resource_exhausted", "message": "overloaded"});
    assert_eq!(gw.result("hot")["error"], overloaded);
    assert_eq!(gw.result("job")["error"], overloaded);
    assert_eq!(
        gw.events("jram").last().unwrap()["error"]["code"],
        "resource_exhausted"
    );
    assert_eq!(gw.result("again")["ok"], true);
    assert_eq!(ol.loaded(), vec!["llama3.2:1b".to_string()]);
}

// ---- NODE-SPEC 11: cancellation, shutdown, retry, reconnect ----

/// Stops the node when dropped, including while a failed assertion unwinds.
struct StopOnDrop<'a>(&'a Node);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

fn many_words() -> String {
    vec!["w"; 200].join(" ")
}
fn last(gw: &MockGateway, id: &str) -> Value {
    gw.events(id).last().cloned().unwrap_or(Value::Null)
}
fn has(gw: &MockGateway, id: &str, t: &str) -> bool {
    gw.events(id).iter().any(|e| e["type"] == t)
}

#[test]
fn cancel_job_ends_running_job() {
    let (gw, ol, n) = setup();
    ol.set_loaded(&["llama3.2:1b"]);
    ol.st.lock().unwrap().chunk_delay = Duration::from_millis(50);
    n.cycle().unwrap();
    gw.send(
        cmd(
            "r",
            "run_inference",
            json!({"job_id": "jc", "model_digest": d('1'), "prompt": many_words()}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| has(&gw, "jc", "token"));
    gw.send(
        cmd("c", "cancel_job", json!({"job_id": "jc"})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| last(&gw, "jc")["type"] == "error");
    assert_eq!(
        last(&gw, "jc")["error"],
        json!({"code": "cancelled", "message": "job cancelled"})
    );
}

#[test]
fn shutdown_ends_running_jobs_with_unavailable() {
    let (gw, ol, mut n) = setup();
    ol.set_loaded(&["llama3.2:1b"]);
    ol.st.lock().unwrap().chunk_delay = Duration::from_millis(50);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    n.cfg.status_listen = format!("127.0.0.1:{port}");
    n.cfg.heartbeat_interval_s = 0.05;
    gw.send(
        cmd(
            "r",
            "run_inference",
            json!({"job_id": "js", "model_digest": d('1'), "prompt": many_words()}),
        ),
        EnvOpts::default(),
    );
    let n = &n;
    std::thread::scope(|sc| {
        let h = sc.spawn(|| n.run(false));
        let _guard = StopOnDrop(n); // a failed wait below must not leave run() going, or the scope never ends
        wait_for(|| has(&gw, "js", "token"));
        let t0 = Instant::now();
        n.shutdown();
        assert_eq!(h.join().unwrap(), 0);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "stopped at the next chunk, not after the grace period"
        );
    });
    assert!(n.drained());
    assert_eq!(
        last(&gw, "js"),
        json!({"type": "error", "error": {"code": "unavailable", "message": "node shutting down"}})
    );
    let beats = gw.st.lock().unwrap().heartbeats.len();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        gw.st.lock().unwrap().heartbeats.len(),
        beats,
        "no heartbeat after shutdown"
    );
    // Poll for the status thread to notice the stop flag instead of sleeping a fixed 100 ms (avoids CI flake).
    wait_for(|| std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    // A command still being handled after shutdown began starts no job.
    let env = gw.envelope(
        &cmd(
            "late",
            "run_inference",
            json!({"job_id": "jl", "model_digest": d('1'), "prompt": "x"}),
        ),
        EnvOpts::default(),
    );
    n.handle_envelope(&env);
    assert_eq!(gw.result("late")["error"]["code"], "unavailable");
    assert_eq!(last(&gw, "jl")["error"]["code"], "unavailable");
}

#[test]
fn shutdown_abandons_jobs_stuck_in_ollama() {
    let (gw, ol, mut n) = setup();
    n.set_shutdown_grace(Duration::from_millis(300));
    ol.set_loaded(&["llama3.2:1b"]);
    ol.st.lock().unwrap().hang = Duration::from_secs(2);
    n.cfg.heartbeat_interval_s = 0.05;
    gw.send(
        cmd(
            "r",
            "run_inference",
            json!({"job_id": "jh", "model_digest": d('1'), "prompt": "x"}),
        ),
        EnvOpts::default(),
    );
    let n = &n;
    std::thread::scope(|sc| {
        let h = sc.spawn(|| n.run(false));
        let _guard = StopOnDrop(n); // a failed wait below must not leave run() going, or the scope never ends
        wait_for(|| has(&gw, "jh", "scheduled"));
        let t0 = Instant::now();
        n.shutdown();
        assert_eq!(h.join().unwrap(), 0);
        assert!(t0.elapsed() < Duration::from_secs(2));
    });
    assert!(!n.drained());
    assert_eq!(n.exec.active_jobs(), 1);
}

#[test]
fn terminal_events_and_results_are_retried() {
    let (gw, ol, n) = setup();
    ol.set_loaded(&["llama3.2:1b"]);
    n.cycle().unwrap();
    let set = |t: usize, r: usize, s: u16| {
        let mut g = gw.st.lock().unwrap();
        (g.fail_terminal, g.fail_results, g.fail_status) = (t, r, s);
    };
    let attempts = |j: &str| {
        gw.st
            .lock()
            .unwrap()
            .terminal_attempts
            .get(j)
            .copied()
            .unwrap_or(0)
    };
    set(1, 1, 503);
    gw.send(
        cmd(
            "r1",
            "run_inference",
            json!({"job_id": "j1", "model_digest": d('1'), "prompt": "a b"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| has(&gw, "j1", "completed"));
    assert_eq!(attempts("j1"), 2);
    assert_eq!(gw.st.lock().unwrap().result_attempts["r1"], 2);
    set(5, 0, 503);
    gw.send(
        cmd(
            "r2",
            "run_inference",
            json!({"job_id": "j2", "model_digest": d('1'), "prompt": "a b"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| attempts("j2") == 3);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(attempts("j2"), 3, "at most 3 attempts");
    assert!(!has(&gw, "j2", "completed"));
    set(1, 0, 404);
    gw.send(
        cmd(
            "r3",
            "run_inference",
            json!({"job_id": "j3", "model_digest": d('1'), "prompt": "a b"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| attempts("j3") == 1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(attempts("j3"), 1, "a 404 is final");
    set(0, 0, 503);
}

/// platform_file is sent as "platform" in capabilities; a bad file stops Node::new (fail closed).
#[test]
fn platform_file_in_capabilities() {
    let (gw, ol, n) = setup();
    assert!(n.capabilities().get("platform").is_none());
    let dir = std::env::temp_dir().join(format!("p2pnode-plat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pf = dir.join("platform.json");
    std::fs::write(
        &pf,
        r#"{"capabilities_version": 1, "os": {"family": "linux", "arch": "amd64"}}"#,
    )
    .unwrap();
    let mut c = cfg_json(&gw, &ol);
    c["platform_file"] = json!(pf.to_str().unwrap());
    let n2 = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    assert_eq!(n2.capabilities()["platform"]["os"]["family"], "linux");
    std::fs::write(&pf, r#"{"capabilities_version": 2}"#).unwrap();
    assert!(Node::new(config::parse(&c.to_string()).unwrap()).is_err());
}

// ---- NODE-SPEC 4.1: model disk quota on the load_model pull path ----
const GIB: i64 = 1 << 30;

fn pull_node(quota_gb: f64, used: i64) -> (MockGateway, MockOllama, Node) {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    ol.st
        .lock()
        .unwrap()
        .sizes
        .insert("llama3.2:1b".into(), used);
    let mut c = cfg_json(&gw, &ol);
    c["allow_pull"] = json!(true);
    c["max_model_disk_gb"] = json!(quota_gb);
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    (gw, ol, n)
}

fn pull_layer(d_: &str, total: i64, done: i64) -> Value {
    json!({"status": "pulling", "digest": format!("sha256:{d_}"), "total": total, "completed": done})
}

/// The same cases as the Python node's test_pull_disk_quota and the Go node's TestPullDiskQuota.
#[test]
fn pull_disk_quota() {
    let la = "a".repeat(64);
    let ok_ev = json!({"status": "success"});
    let mut crossing = vec![
        json!({"status": "pulling manifest"}),
        pull_layer(&la, GIB + 1, 0),
    ];
    for i in 0..20 {
        crossing.push(pull_layer(&la, GIB + 1, i));
    }
    crossing.push(ok_ev.clone());
    // (name, quota GB, used, events, pulled size, code, message, installed, deleted, pulled)
    let cases: Vec<(
        &str,
        f64,
        i64,
        Vec<Value>,
        i64,
        &str,
        &str,
        bool,
        bool,
        bool,
    )> = vec![
        (
            "no quota",
            0.0,
            0,
            vec![ok_ev.clone()],
            1000,
            "permission_denied",
            "disk_quota_unset",
            false,
            false,
            false,
        ),
        (
            "installed models fill the quota",
            1.0,
            GIB,
            vec![ok_ev.clone()],
            1000,
            "resource_exhausted",
            "disk_quota_exceeded",
            false,
            false,
            false,
        ),
        (
            "layer crosses the quota",
            2.0,
            GIB,
            crossing,
            1000,
            "resource_exhausted",
            "disk_quota_exceeded",
            false,
            false,
            true,
        ),
        (
            "ollama error",
            5.0,
            0,
            vec![
                json!({"status": "pulling manifest"}),
                json!({"error": "pull model manifest: file does not exist"}),
            ],
            1000,
            "internal",
            "pull failed",
            false,
            false,
            true,
        ),
        (
            "result above the quota is deleted",
            2.0,
            GIB,
            vec![pull_layer(&la, 10, 0), ok_ev.clone()],
            GIB + 1,
            "resource_exhausted",
            "disk_quota_exceeded",
            false,
            true,
            true,
        ),
        (
            "broken line after success",
            5.0,
            0,
            vec![ok_ev.clone(), json!({"__raw": "not json"})],
            1000,
            "internal",
            "pull failed",
            true,
            false,
            true,
        ),
        (
            "fits",
            2.0,
            GIB,
            vec![pull_layer(&la, GIB / 2, 0), ok_ev.clone()],
            GIB / 2,
            "",
            "",
            true,
            false,
            true,
        ),
    ];
    for (name, quota, used, events, size, code, msg, installed, deleted, pulled) in cases {
        let (gw, ol, n) = pull_node(quota, used);
        {
            let mut s = ol.st.lock().unwrap();
            s.pull_events = Some(events);
            s.pull_size = size;
            s.pull_delay = Duration::from_millis(20);
        }
        n.cycle().unwrap();
        let start = Instant::now();
        gw.send(
            cmd(
                "p",
                "load_model",
                json!({"model": {"name": "llama3.1:8b", "digest": d('e')}}),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        wait_for(|| !gw.result("p").is_null());
        let elapsed = start.elapsed();
        let r = gw.result("p");
        let s = ol.st.lock().unwrap();
        if code.is_empty() {
            assert_eq!(r["ok"], true, "{name}: {r}");
            assert!(s.loaded.contains("llama3.1:8b"), "{name}");
        } else {
            assert_eq!(
                r["error"],
                json!({"code": code, "message": msg}),
                "{name}: {r}"
            );
            assert!(!s.loaded.contains("llama3.1:8b"), "{name}");
        }
        assert_eq!(
            s.installed.contains_key("llama3.1:8b"),
            installed,
            "{name} installed"
        );
        let pulls: Vec<&Value> = s
            .requests
            .iter()
            .filter(|q| q["path"] == "/api/pull")
            .collect();
        let deletes = s
            .requests
            .iter()
            .filter(|q| q["path"] == "/api/delete")
            .count();
        assert_eq!(pulls.len(), pulled as usize, "{name} pulls");
        for p in pulls {
            assert_eq!(
                p["body"],
                json!({"model": "llama3.1:8b", "stream": true}),
                "{name}"
            );
        }
        assert_eq!(deletes, deleted as usize, "{name} deletes");
        if name == "layer crosses the quota" {
            // SECURITY: stopped at the first layer report, not after the 20 progress lines that follow (CWE-400).
            assert!(
                elapsed < Duration::from_millis(20 * 20),
                "{name}: read the whole stream ({elapsed:?})"
            );
        }
    }
}

/// A pull that sends nothing for the idle limit fails instead of holding the model lock; one that keeps reporting
/// progress may run longer than the limit (NODE-SPEC 4.1).
#[test]
fn pull_idle_limit() {
    let ol = MockOllama::new(&[]);
    let o = Ollama::with_pull_idle(&ol.url, false, Duration::from_millis(150));
    {
        let mut s = ol.st.lock().unwrap();
        s.pull_events = Some(vec![
            json!({"status": "pulling manifest"}),
            json!({"status": "success"}),
        ]);
        s.pull_delay = Duration::from_millis(1500); // silent after the first line
    }
    let start = Instant::now();
    let mut n = 0;
    assert!(
        o.pull_stream("m:1", |_| {
            n += 1;
            true
        })
        .is_err(),
        "a stalled pull must fail"
    );
    assert!(
        start.elapsed() < Duration::from_millis(1200) && n == 1,
        "{:?} {n}",
        start.elapsed()
    );
    {
        let mut s = ol.st.lock().unwrap();
        let mut ev: Vec<Value> = (0..6)
            .map(|i| pull_layer(&"a".repeat(64), 1000, i * 100))
            .collect();
        ev.push(json!({"status": "success"}));
        s.pull_events = Some(ev);
        s.pull_delay = Duration::from_millis(80);
    }
    let mut seen = 0;
    assert!(o
        .pull_stream("m:2", |_| {
            seen += 1;
            true
        })
        .is_ok());
    assert_eq!(seen, 7);
}

/// run_job / cancel_run forwarding to a p2psandbox runner (src/sandbox.rs), against a fake runner on a Unix socket.
///
/// Security coverage: deny by default without sandbox_socket; DISABLED and the mode's origin rule refuse; a
/// public-network job needs serve_public_network while cancel_run does not; the signed envelope reaches the runner
/// unchanged; one job at a time; workspace snapshots are refused (not advertised); inputs by reference (inputs_v1)
/// are checked before any download, fetched with the session token and grant, checked by size and SHA-256, retried
/// on a busy gateway and passed to the runner, while a changed or revoked input never reaches it; oversized,
/// chunked, non-JSON and unknown-code runner answers become fixed errors; an unreachable runner is "unavailable"; a
/// bad sandbox_socket is a config error.
#[cfg(unix)]
mod sandbox_forwarding {
    use super::*;
    use p2pnode::sandbox;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Condvar;

    const INFO: &str = r#"{"runner_version": "test", "network": "none", "features": ["inputs_v1"], "platform": {"capabilities_version": 1}}"#;

    #[derive(Default)]
    struct RState {
        seen: Vec<(String, Value)>,
        reply: HashMap<String, (u16, String)>,
        hold: bool,
    }
    /// A p2psandbox stand-in: records each POST body and answers from `reply` (status, raw body) with an HTTP/1.0
    /// answer, as the Go runner does for an HTTP/1.0 request. `hold` blocks POST answers until released.
    struct FakeRunner {
        dir: std::path::PathBuf,
        sock: String,
        st: Arc<(Mutex<RState>, Condvar)>,
    }
    impl FakeRunner {
        fn new() -> FakeRunner {
            // Short folder: a Unix socket path is at most about 100 bytes.
            let dir = std::path::PathBuf::from(format!("/tmp/sbx{}", hx(&rand_bytes(4))));
            std::fs::create_dir(&dir).unwrap();
            let sock = dir.join("s.sock").to_string_lossy().to_string();
            let mut rs = RState::default();
            rs.reply.insert(
                "/v1/sandbox/run".into(),
                (200, json!({"ok": true, "evidence": {"status": "succeeded"}, "artifact_zip_b64": "UEs="}).to_string()),
            );
            rs.reply.insert(
                "/v1/sandbox/cancel".into(),
                (200, r#"{"ok": true, "cancelled": true}"#.into()),
            );
            let st = Arc::new((Mutex::new(rs), Condvar::new()));
            let ln = UnixListener::bind(&sock).unwrap();
            let st2 = st.clone();
            std::thread::spawn(move || {
                for c in ln.incoming() {
                    let Ok(c) = c else { break };
                    let st = st2.clone();
                    std::thread::spawn(move || serve(c, st));
                }
            });
            FakeRunner { dir, sock, st }
        }
        fn set_reply(&self, route: &str, status: u16, body: &str) {
            self.st
                .0
                .lock()
                .unwrap()
                .reply
                .insert(route.into(), (status, body.into()));
        }
        fn seen(&self) -> Vec<(String, Value)> {
            self.st.0.lock().unwrap().seen.clone()
        }
        fn hold(&self, on: bool) {
            self.st.0.lock().unwrap().hold = on;
            self.st.1.notify_all();
        }
    }
    impl Drop for FakeRunner {
        fn drop(&mut self) {
            self.hold(false);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    fn serve(mut c: UnixStream, st: Arc<(Mutex<RState>, Condvar)>) {
        let mut raw = vec![];
        let mut buf = [0u8; 4096];
        let end = loop {
            if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            match c.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_string();
        let mut parts = head.split(' ');
        let (method, route) = (
            parts.next().unwrap_or("").to_string(),
            parts.next().unwrap_or("").to_string(),
        );
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while raw.len() < end + 4 + len {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
        let (status, body) = if method == "GET" {
            (200, INFO.to_string())
        } else {
            let b: Value =
                serde_json::from_slice(&raw[end + 4..end + 4 + len]).unwrap_or(Value::Null);
            let (m, cv) = &*st;
            let mut g = m.lock().unwrap();
            g.seen.push((route.clone(), b));
            while g.hold {
                g = cv.wait(g).unwrap();
            }
            g.reply.get(&route).cloned().unwrap_or((404, "{}".into()))
        };
        let _ = write!(
            c,
            "HTTP/1.0 {status} X\r\nContent-Type: application/json\r\n\r\n{body}"
        );
    }

    fn job(extra: Value) -> Value {
        let mut j = json!({"job_id": "j1", "wall_s": 30, "steps": [{"argv": ["true"]}]});
        for (k, v) in extra.as_object().unwrap() {
            j[k] = v.clone();
        }
        j
    }
    fn make(gw: &MockGateway, ol: &MockOllama, over: Value) -> Node {
        let mut c = cfg_json(gw, ol);
        for (k, v) in over.as_object().unwrap() {
            c[k] = v.clone();
        }
        Node::new(config::parse(&c.to_string()).unwrap()).unwrap()
    }
    fn caps(gw: &MockGateway) -> Value {
        gw.st.lock().unwrap().caps.clone()
    }
    fn last_sent(gw: &MockGateway) -> Value {
        gw.st.lock().unwrap().queue.last().cloned().unwrap()
    }

    #[test]
    fn capabilities_carry_the_runner_record_and_run_job_forwards_unchanged() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        assert_eq!(caps(&gw)["sandbox"]["network"], "none");
        assert_eq!(caps(&gw)["sandbox"]["node_features"], json!(["inputs_v1"]));
        gw.send(cmd("r1", "run_job", job(json!({}))), EnvOpts::default());
        let sent = last_sent(&gw);
        n.cycle().unwrap();
        n.wait_sandbox();
        let res = gw.result("r1");
        assert_eq!(res["ok"], true);
        assert_eq!(
            res["result"],
            json!({"evidence": {"status": "succeeded"}, "artifact_zip_b64": "UEs="})
        );
        assert_eq!(
            r.seen()[0],
            ("/v1/sandbox/run".to_string(), json!({"envelope": sent}))
        );
        gw.send(
            cmd("c1", "cancel_run", json!({"job_id": "j1"})),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(
            gw.result("c1"),
            json!({"command_id": "c1", "ok": true, "result": {"cancelled": true}})
        );
        assert_eq!(r.seen()[1].0, "/v1/sandbox/cancel");
    }

    #[test]
    fn refusals_no_socket_mode_origin_public_network_inputs_workspace() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let off = make(&gw, &ol, json!({}));
        off.cycle().unwrap();
        assert!(caps(&gw).get("sandbox").is_none());
        gw.send(cmd("a", "run_job", job(json!({}))), EnvOpts::default());
        gw.send(
            cmd("b", "cancel_run", json!({"job_id": "j1"})),
            EnvOpts::default(),
        );
        off.cycle().unwrap();
        assert_eq!(
            gw.result("a")["error"],
            json!({"code": "permission_denied", "message": "sandbox_disabled"})
        );
        assert_eq!(emsg(&gw.result("b")), "sandbox_disabled");
        drop(off);

        let dis = make(
            &gw,
            &ol,
            json!({"sandbox_socket": r.sock, "mode": "DISABLED"}),
        );
        dis.cycle().unwrap();
        gw.send(cmd("x", "run_job", job(json!({}))), EnvOpts::default());
        dis.cycle().unwrap();
        assert_eq!(emsg(&gw.result("x")), "disabled");
        drop(dis);

        let n = make(
            &gw,
            &ol,
            json!({"sandbox_socket": r.sock, "mode": "ADMIN_ONLY"}),
        );
        n.cycle().unwrap();
        gw.send(
            cmd("o", "run_job", job(json!({"origin": "owner"}))),
            EnvOpts::default(),
        );
        gw.send(cmd("none", "run_job", job(json!({}))), EnvOpts::default());
        // serve_public_network is off
        gw.send(
            cmd("p", "run_job", job(json!({"origin": "public_network"}))),
            EnvOpts::default(),
        );
        gw.send(
            cmd(
                "w",
                "run_job",
                job(json!({"origin": "admin", "workspace": {"project_id": "p"}})),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        for id in ["o", "none", "p"] {
            assert_eq!(emsg(&gw.result(id)), "origin_denied", "{id}");
        }
        assert_eq!(ecode(&gw.result("w")), "failed_precondition");
        assert!(r.seen().is_empty(), "nothing reached the runner");
        // cancel_run is not subject to the public-network opt-in (it starts no work)
        gw.send(
            cmd(
                "pc",
                "cancel_run",
                json!({"job_id": "j1", "origin": "public_network"}),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(gw.result("pc")["ok"], true);
        // no job starts once shutdown has begun (NODE-SPEC 11)
        n.shutdown();
        n.handle_envelope(&gw.envelope(
            &cmd("s", "run_job", job(json!({"origin": "admin"}))),
            EnvOpts::default(),
        ));
        assert_eq!(ecode(&gw.result("s")), "unavailable");
    }

    // ---- inputs by reference (inputs_v1) ----
    fn grant() -> String {
        d('a')
    }
    fn fid(i: u32) -> String {
        format!("{i:032}")
    }
    fn sha(b: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hx(&Sha256::digest(b))
    }
    /// One signed input entry for `data` served as file `i`, with `over` replacing fields.
    fn input_ref(i: u32, data: &[u8], over: Value) -> Value {
        let mut v = json!({"path": format!("in/f{i}"), "sha256": sha(data), "bytes": data.len(), "file_id": fid(i)});
        for (k, x) in over.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }
    fn serve_files(gw: &MockGateway, files: &[(u32, &[u8])]) {
        let mut g = gw.st.lock().unwrap();
        for (i, b) in files {
            g.files.insert(fid(*i), b.to_vec());
        }
        g.file_grant = grant();
    }
    fn file_requests(gw: &MockGateway) -> Vec<(String, String)> {
        gw.st.lock().unwrap().file_requests.clone()
    }

    #[test]
    fn inputs_are_downloaded_checked_and_passed_to_the_runner() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let (a, b): (&[u8], &[u8]) = (b"hello", b"");
        serve_files(&gw, &[(1, a), (2, b)]);
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        let inputs = json!([input_ref(1, a, json!({})), input_ref(2, b, json!({}))]);
        gw.send(
            cmd(
                "r1",
                "run_job",
                job(json!({"inputs": inputs, "input_grant": grant()})),
            ),
            EnvOpts::default(),
        );
        let sent = last_sent(&gw);
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(gw.result("r1")["ok"], true, "{}", gw.result("r1"));
        assert_eq!(
            r.seen()[0],
            (
                "/v1/sandbox/run".to_string(),
                json!({"envelope": sent, "input_data": [base64_encode(a), ""]})
            )
        );
        assert_eq!(
            file_requests(&gw),
            vec![(fid(1), grant()), (fid(2), grant())]
        );
    }

    #[test]
    fn a_changed_or_revoked_input_never_reaches_the_runner() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let a: &[u8] = b"hello";
        serve_files(&gw, &[(1, a), (3, b"hello!")]);
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        let cases = [
            (
                "digest",
                json!([input_ref(1, a, json!({"sha256": d('b')}))]),
                grant(),
            ),
            ("bigger", json!([input_ref(3, a, json!({}))]), grant()),
            ("grant", json!([input_ref(1, a, json!({}))]), d('c')),
            ("gone", json!([input_ref(9, a, json!({}))]), grant()),
        ];
        for (id, inputs, g) in cases {
            gw.send(
                cmd(
                    id,
                    "run_job",
                    job(json!({"inputs": inputs, "input_grant": g})),
                ),
                EnvOpts::default(),
            );
            n.cycle().unwrap();
            n.wait_sandbox();
            assert_eq!(
                gw.result(id)["error"],
                json!({"code": "aborted", "message": "a run input changed or is no longer granted"}),
                "{id}"
            );
        }
        gw.st.lock().unwrap().file_status = vec![500];
        gw.send(
            cmd(
                "e",
                "run_job",
                job(json!({"inputs": [input_ref(1, a, json!({}))], "input_grant": grant()})),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(
            gw.result("e")["error"],
            json!({"code": "unavailable", "message": "run inputs could not be downloaded"})
        );
        assert!(r.seen().is_empty(), "nothing reached the runner");
    }

    #[test]
    fn a_busy_gateway_is_retried_then_given_up() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let a: &[u8] = b"x";
        serve_files(&gw, &[(1, a)]);
        let mut n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.input_retry_wait = Duration::from_millis(30);
        n.cycle().unwrap();
        let inputs = json!([input_ref(1, a, json!({}))]);
        gw.st.lock().unwrap().file_status = vec![503, 429];
        gw.send(
            cmd(
                "ok",
                "run_job",
                job(json!({"inputs": inputs, "input_grant": grant()})),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(gw.result("ok")["ok"], true);
        assert_eq!(file_requests(&gw).len(), 3);
        {
            let mut g = gw.st.lock().unwrap();
            g.file_requests.clear();
            g.file_status = vec![503; 6];
        }
        gw.send(
            cmd(
                "busy",
                "run_job",
                job(json!({"job_id": "j2", "inputs": inputs, "input_grant": grant()})),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(
            gw.result("busy")["error"],
            json!({"code": "unavailable", "message": "run inputs could not be downloaded"})
        );
        assert_eq!(file_requests(&gw).len(), 5);
        assert_eq!(r.seen().len(), 1);
    }

    #[test]
    fn bad_input_lists_are_refused_before_any_download() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let one = json!({"path": "a", "sha256": d('0'), "bytes": 1, "file_id": fid(1)});
        let with = |k: &str, v: Value| {
            let mut o = one.clone();
            o[k] = v;
            o
        };
        let g = grant();
        let cases: Vec<(Value, &str)> = vec![
            (
                json!({"inputs": "x", "input_grant": g}),
                "inputs must be a list of at most 256",
            ),
            (
                json!({"inputs": vec![one.clone(); 257], "input_grant": g}),
                "inputs must be a list of at most 256",
            ),
            (json!({"inputs": [one]}), "input_grant is invalid"),
            (
                json!({"inputs": [one], "input_grant": "A".repeat(64)}),
                "input_grant is invalid",
            ),
            (
                json!({"inputs": [5], "input_grant": g}),
                "inputs[] must be objects",
            ),
            (
                json!({"inputs": [with("bytes", json!(-1))], "input_grant": g}),
                "inputs[].bytes is invalid",
            ),
            (
                json!({"inputs": [with("bytes", json!(1.5))], "input_grant": g}),
                "inputs[].bytes is invalid",
            ),
            (
                json!({"inputs": [with("bytes", json!("1"))], "input_grant": g}),
                "inputs[].bytes is invalid",
            ),
            (
                json!({"inputs": [with("sha256", json!("0".repeat(63)))], "input_grant": g}),
                "inputs[] has an invalid sha256 or file_id",
            ),
            (
                json!({"inputs": [with("file_id", json!("../x"))], "input_grant": g}),
                "inputs[] has an invalid sha256 or file_id",
            ),
            (
                json!({"inputs": [with("bytes", json!(40 << 20)), with("bytes", json!(40 << 20))], "input_grant": g}),
                "inputs are larger than this node accepts",
            ),
        ];
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        for (i, (extra, msg)) in cases.iter().enumerate() {
            let id = format!("b{i}");
            gw.send(cmd(&id, "run_job", job(extra.clone())), EnvOpts::default());
            n.cycle().unwrap();
            assert_eq!(
                gw.result(&id)["error"],
                json!({"code": "invalid_argument", "message": msg}),
                "{i}"
            );
        }
        assert!(file_requests(&gw).is_empty());
        assert!(r.seen().is_empty());
    }

    #[test]
    fn no_or_empty_inputs_need_no_grant_and_send_no_input_data() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        gw.send(
            cmd("e", "run_job", job(json!({"inputs": []}))),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        gw.send(
            cmd("n", "run_job", job(json!({"job_id": "j2", "inputs": null}))),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(gw.result("e")["ok"], true);
        assert_eq!(gw.result("n")["ok"], true);
        let seen = r.seen();
        assert_eq!(seen.len(), 2);
        for (_, req) in seen {
            assert!(req.get("input_data").is_none());
        }
    }

    #[test]
    fn an_expired_session_makes_the_node_register_again() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let a: &[u8] = b"x";
        serve_files(&gw, &[(1, a)]);
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        gw.st.lock().unwrap().file_status = vec![401];
        gw.send(
            cmd(
                "x",
                "run_job",
                job(json!({"inputs": [input_ref(1, a, json!({}))], "input_grant": grant()})),
            ),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(
            gw.result("x")["error"],
            json!({"code": "unavailable", "message": "gateway session expired"})
        );
        assert!(!n.registered());
        n.cycle().unwrap();
        assert!(n.registered());
        assert!(r.seen().is_empty());
    }

    #[test]
    fn one_job_at_a_time() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        r.hold(true);
        gw.send(cmd("r1", "run_job", job(json!({}))), EnvOpts::default());
        n.cycle().unwrap();
        wait_for(|| r.seen().len() == 1);
        gw.send(
            cmd("r2", "run_job", job(json!({"job_id": "j2"}))),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        assert_eq!(
            gw.result("r2")["error"],
            json!({"code": "resource_exhausted", "message": "sandbox busy"})
        );
        r.hold(false);
        n.wait_sandbox();
        assert_eq!(gw.result("r1")["ok"], true);
        // the flag is clear again
        gw.send(
            cmd("r3", "run_job", job(json!({"job_id": "j3"}))),
            EnvOpts::default(),
        );
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(gw.result("r3")["ok"], true);
    }

    #[test]
    fn runner_answers_are_bounded_and_codes_allow_listed() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let n = make(&gw, &ol, json!({"sandbox_socket": r.sock}));
        n.cycle().unwrap();
        let long = json!({"ok": false, "error": {"code": "evil_code", "message": "x".repeat(300)}})
            .to_string();
        let cases: [(u16, &str, (&str, &str)); 4] = [
            (200, "not json", ("internal", "sandbox answer invalid")),
            (200, "[1]", ("internal", "sandbox answer invalid")),
            (400, &long, ("internal", "sandbox refused the job")),
            (
                403,
                r#"{"ok": false, "error": {"code": "replay", "message": "replay"}}"#,
                ("replay", "replay"),
            ),
        ];
        for (i, (status, body, want)) in cases.iter().enumerate() {
            r.set_reply("/v1/sandbox/run", *status, body);
            let id = format!("r{i}");
            gw.send(
                cmd(&id, "run_job", job(json!({"job_id": format!("j{i}")}))),
                EnvOpts::default(),
            );
            n.cycle().unwrap();
            n.wait_sandbox();
            assert_eq!(
                gw.result(&id)["error"],
                json!({"code": want.0, "message": want.1}),
                "{body}"
            );
        }
        // A lowered bound on a client of its own (a global hook would leak into the tests running in parallel).
        r.set_reply(
            "/v1/sandbox/run",
            200,
            &json!({"ok": true, "evidence": "y".repeat(200)}).to_string(),
        );
        let mut small = sandbox::SandboxClient::new(&r.sock);
        small.max_run = 64;
        let e = small
            .run(&json!({}), Duration::from_secs(5), &[])
            .unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            ("internal", "sandbox answer too large")
        );
    }

    #[test]
    fn unreachable_runner_is_unavailable_and_not_advertised() {
        let (gw, ol, r) = (
            MockGateway::new(),
            MockOllama::new(&[("llama3.2:1b", d('1'))]),
            FakeRunner::new(),
        );
        let missing = r.dir.join("missing.sock").to_string_lossy().to_string();
        let n = make(&gw, &ol, json!({"sandbox_socket": missing}));
        n.cycle().unwrap();
        assert!(caps(&gw).get("sandbox").is_none());
        gw.send(cmd("r", "run_job", job(json!({}))), EnvOpts::default());
        n.cycle().unwrap();
        n.wait_sandbox();
        assert_eq!(
            gw.result("r")["error"],
            json!({"code": "unavailable", "message": "sandbox unreachable"})
        );
    }

    #[test]
    fn bad_sandbox_socket_values_and_wall_timeout() {
        for bad in [
            json!("relative.sock"),
            json!(format!("/{}", "a".repeat(100))),
            json!(5),
            json!("/a\u{0}b"),
        ] {
            let c = json!({"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "gw-1", "gateway_public_key_hex": d('0'), "sandbox_socket": bad});
            assert!(config::parse(&c.to_string()).is_err(), "{bad}");
        }
        let c = json!({"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "gw-1", "gateway_public_key_hex": d('0'), "sandbox_socket": "/run//p2p/./x/../s.sock"});
        assert_eq!(
            config::parse(&c.to_string()).unwrap().sandbox_socket,
            "/run/p2p/s.sock"
        );
        assert_eq!(
            sandbox::wall_timeout(&json!({"wall_s": 60})),
            Duration::from_secs(90)
        );
        for bad in [
            Value::Null,
            json!(0),
            json!(-1),
            json!(3601),
            json!(true),
            json!("60"),
        ] {
            assert_eq!(
                sandbox::wall_timeout(&json!({"wall_s": bad})),
                Duration::from_secs(3630),
                "{bad}"
            );
        }
    }

    #[test]
    fn answer_parser_refuses_chunked_and_short_bodies() {
        let ok = sandbox::parse_answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}junk", 64)
            .unwrap();
        assert_eq!(ok, (200, json!({})));
        for bad in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n{}",
            b"SPDY 200 OK\r\n\r\n{}",
            b"HTTP/1.1 2000 OK\r\n\r\n{}",
        ] {
            assert_eq!(
                sandbox::parse_answer(bad, 64).unwrap_err().message,
                "sandbox answer invalid"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Idle-time self-training (ADR-023 slice S2b): the gate, the heartbeat and status fields, and eval_job end to end
// against the mock gateway and mock Ollama. The pure parts and the stoppable client are in tests/selftrain.rs.
// SECURITY: these pin the fail-closed behaviour: nothing runs unless the operator opted in and the node itself is
// idle_ready, an eval never loads a model, and real work always wins (CWE-400, CWE-636, NIST AC-3).
// ---------------------------------------------------------------------------------------------------------------

fn eval_body(digest: &str, max_tokens: u64, tasks: &[(&str, &str)]) -> Value {
    json!({"job_id": "ej1", "model_digest": digest, "max_tokens": max_tokens,
        "tasks": tasks.iter().map(|(id, p)| json!({"id": id, "prompt": p})).collect::<Vec<_>>()})
}
fn basic_eval() -> Value {
    eval_body(&d('1'), 32, &[("a1", "What is 2+2?")])
}
/// The non-empty prompts the mock backend received on /api/generate.
fn eval_prompts(ol: &MockOllama) -> Vec<Value> {
    ol.st
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|r| r["path"] == "/api/generate" && r["body"]["prompt"] != "")
        .map(|r| r["body"].clone())
        .collect()
}
fn err_of(r: &Value) -> (String, String) {
    (ecode(r), emsg(r))
}
fn pair(a: &str, b: &str) -> (String, String) {
    (a.to_string(), b.to_string())
}
fn many(word: &str, n: usize) -> String {
    vec![word; n].join(" ")
}

/// Node readings the tests control: unplugged or not (`battery`), and the CPU reading while an eval runs.
#[derive(Default)]
struct Host {
    battery: std::sync::atomic::AtomicBool,
    busy_cpu_while_eval: std::sync::atomic::AtomicBool,
}

/// A node opted in for eval jobs with llama3.2:1b loaded and every host reading idle; no settling period.
fn st_setup() -> (MockGateway, MockOllama, Node, Arc<Host>) {
    let (gw, ol, mut n) = setup();
    let st = &mut n.cfg.self_training;
    st.enabled = true;
    st.idle_after_s = 0; // no settling period (the config parser's minimum is 60 s)
    st.allow_gpu_with_loaded_models = true; // the mock host reports no GPU figure
    let host = Arc::new(Host::default());
    let h = host.clone();
    n.probe_hook = Some(Arc::new(move |p: &mut p2pnode::selftrain::IdleProbe| {
        use std::sync::atomic::Ordering;
        p.cpu_util_pct = if p.idle_work_busy && h.busy_cpu_while_eval.load(Ordering::SeqCst) {
            100.0
        } else {
            0.0
        };
        p.ram_util_pct = 0.0;
        p.temp_c = 0.0;
        p.user_input_known = false;
        p.on_battery = if h.battery.load(Ordering::SeqCst) {
            "yes"
        } else {
            "no"
        };
    }));
    ol.set_loaded(&["llama3.2:1b"]);
    n.cycle().unwrap();
    (gw, ol, n, host)
}

/// Sends one eval_job and waits for its command_result.
fn eval_result(gw: &MockGateway, n: &Node, cid: &str, body: Value) -> Value {
    gw.send(cmd(cid, "eval_job", body), EnvOpts::default());
    n.cycle().unwrap();
    wait_for(|| !gw.result(cid).is_null());
    gw.result(cid)
}

/// Starts an eval whose answer takes seconds and waits until the backend is working on it.
fn slow_eval(gw: &MockGateway, ol: &MockOllama, n: &Node, cid: &str, tasks: &[(&str, &str)]) {
    ol.st.lock().unwrap().chunk_delay = Duration::from_millis(50);
    gw.send(
        cmd(cid, "eval_job", eval_body(&d('1'), 64, tasks)),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| n.eval_busy() && !eval_prompts(ol).is_empty());
}

#[test]
fn self_training_disabled_node_reports_nothing_and_refuses_idle_work() {
    let (gw, ol, n) = setup();
    ol.set_loaded(&["llama3.2:1b"]);
    n.cycle().unwrap();
    assert_eq!(
        gw.st.lock().unwrap().caps["self_training"],
        json!({"enabled": false})
    );
    let hb = gw.st.lock().unwrap().heartbeats.last().unwrap()["status"].clone();
    assert!(
        hb.get("idle_ready").is_none() && hb.get("idle_blocked_by").is_none(),
        "{hb}"
    );
    // Refused before any handler, even with a body that would otherwise be invalid; other commands are untouched.
    gw.send(
        cmd("st1", "eval_job", json!({"job_id": "e1"})),
        EnvOpts::default(),
    );
    gw.send(
        cmd("st2", "train_job", json!({"job_id": "t1"})),
        EnvOpts::default(),
    );
    gw.send(cmd("st3", "eval_job", basic_eval()), EnvOpts::default());
    // A type that is not a plain string is no command type at all: it can neither pass the gate nor reach a handler.
    gw.send(
        json!({"command_id": "st4", "type": ["eval_job"], "eval_job": basic_eval()}),
        EnvOpts::default(),
    );
    gw.send(cmd("hc", "health_check", json!({})), EnvOpts::default());
    n.cycle().unwrap();
    for cid in ["st1", "st2", "st3"] {
        let r = gw.result(cid);
        assert_eq!(r["ok"], false);
        assert_eq!(
            err_of(&r),
            pair("permission_denied", "self_training_disabled"),
            "{cid}"
        );
    }
    assert_eq!(gw.result("st4")["ok"], false);
    assert_eq!(
        err_of(&gw.result("st4")),
        pair("invalid_argument", "unknown_op")
    );
    assert_eq!(gw.result("hc")["ok"], true);
    assert_eq!(
        gw.result("hc")["capabilities"]["self_training"],
        json!({"enabled": false})
    );
    assert!(eval_prompts(&ol).is_empty());
    assert_eq!(
        n.status()["self_training"],
        json!({"enabled": false, "idle_ready": false, "idle_blocked_by": [], "minutes_used_today": 0.0})
    );
}

#[test]
fn self_training_enabled_node_reports_caps_heartbeat_and_status() {
    let (gw, _ol, mut n) = setup();
    n.cfg.self_training.enabled = true;
    n.probe_hook = Some(Arc::new(|p: &mut p2pnode::selftrain::IdleProbe| {
        p.on_battery = "no"
    }));
    n.cycle().unwrap();
    assert_eq!(
        gw.st.lock().unwrap().caps["self_training"],
        json!({"enabled": true, "kinds": ["eval"], "windows": [], "max_minutes_per_day": 180, "max_gpu_util_pct": 10, "preempt_s": 10})
    );
    let hb = gw.st.lock().unwrap().heartbeats.last().unwrap()["status"].clone();
    // A node that just started cannot be ready yet: the conditions must hold for idle_after_s first.
    assert_eq!(hb["idle_ready"], false);
    let blocked = hb["idle_blocked_by"].as_array().unwrap().clone();
    assert!(!blocked.is_empty());
    // Fixed tokens only (CWE-117).
    assert!(blocked.iter().all(|b| b
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'))));
    let st = n.status()["self_training"].clone();
    assert_eq!(
        (st["enabled"].clone(), st["idle_ready"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(st["idle_blocked_by"], hb["idle_blocked_by"]);
    // Opted in for eval only: train_job is still refused; eval_job passes the gate and is then judged on its body.
    gw.send(
        cmd("t", "train_job", json!({"job_id": "t2"})),
        EnvOpts::default(),
    );
    gw.send(
        cmd("e", "eval_job", json!({"job_id": "e2"})),
        EnvOpts::default(),
    );
    gw.send(
        cmd("e3", "eval_job", json!("not an object")),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    assert_eq!(
        err_of(&gw.result("t")),
        pair("permission_denied", "self_training_disabled")
    );
    assert_eq!(
        err_of(&gw.result("e")),
        pair("invalid_argument", "invalid eval_job")
    );
    assert_eq!(
        err_of(&gw.result("e3")),
        pair("invalid_argument", "invalid eval_job")
    );
    // Opted in for train as well: there is no handler, so the command ends as an unknown operation, not as work.
    n.cfg.self_training.kinds = vec!["eval".into(), "train".into()];
    gw.send(
        cmd("t2", "train_job", json!({"job_id": "t3"})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    assert_eq!(
        err_of(&gw.result("t2")),
        pair("invalid_argument", "unknown_op")
    );
}

#[test]
fn self_training_public_network_gate_comes_before_the_idle_gate() {
    let (gw, ol, n, _) = st_setup();
    let mut b = basic_eval();
    b["origin"] = json!("public_network");
    assert_eq!(
        err_of(&eval_result(&gw, &n, "pn", b)),
        pair("permission_denied", "origin_denied")
    );
    assert!(eval_prompts(&ol).is_empty());
}

#[test]
fn self_training_invalid_eval_job_never_reaches_the_backend() {
    let (gw, ol, n, _) = st_setup();
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../spec/vectors.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    // Every invalid body of the shared vectors, sent as a real signed command to an idle, opted-in node.
    let bad: Vec<Value> = v["self_training"]["eval_job"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["ok"] == false)
        .cloned()
        .collect();
    assert!(bad.len() >= 30);
    for (i, chunk) in bad.chunks(16).enumerate() {
        for (j, c) in chunk.iter().enumerate() {
            gw.send(
                cmd(&format!("bad{}", i * 16 + j), "eval_job", c["body"].clone()),
                EnvOpts::default(),
            );
        }
        n.cycle().unwrap(); // a heartbeat handles at most 32 commands
    }
    for (i, c) in bad.iter().enumerate() {
        let r = gw.result(&format!("bad{i}"));
        assert_eq!(
            err_of(&r),
            pair("invalid_argument", "invalid eval_job"),
            "{}",
            c["name"]
        );
    }
    assert!(eval_prompts(&ol).is_empty());
    assert!(!n.eval_busy());
}

#[test]
fn self_training_eval_job_at_the_limits_runs() {
    let (gw, _ol, n, _) = st_setup();
    let ids: Vec<String> = (1..=16).map(|i| format!("t{}", "x".repeat(i))).collect();
    let long = "p".repeat(1000);
    let tasks: Vec<(&str, &str)> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), if i == 0 { long.as_str() } else { "p" }))
        .collect();
    let r = eval_result(&gw, &n, "limits", eval_body(&d('1'), 256, &tasks));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["eval"]["outputs"].as_array().unwrap().len(), 16);
}

#[test]
fn self_training_eval_job_preconditions_in_order() {
    let (gw, ol, mut n, _) = st_setup();
    // A digest the node does not hold; the gateway's idea of a name is never used.
    assert_eq!(
        err_of(&eval_result(
            &gw,
            &n,
            "p1",
            eval_body(&d('9'), 32, &[("a1", "x")])
        )),
        pair("not_found", "model not found")
    );
    // Installed but not loaded: an eval never loads a model.
    assert_eq!(
        err_of(&eval_result(
            &gw,
            &n,
            "p2",
            eval_body(&d('2'), 32, &[("a1", "x")])
        )),
        pair("failed_precondition", "model_not_loaded")
    );
    // allowed_models still applies to idle work (and is checked before "loaded").
    n.cfg.allowed_models = vec!["qwen2.5:7b".into()];
    assert_eq!(
        err_of(&eval_result(&gw, &n, "p3", basic_eval())),
        pair("permission_denied", "model_not_allowed")
    );
    assert_eq!(
        err_of(&eval_result(
            &gw,
            &n,
            "p3b",
            eval_body(&d('2'), 32, &[("a1", "x")])
        )),
        pair("permission_denied", "model_not_allowed")
    );
    n.cfg.allowed_models = vec![];
    // A node in mode DISABLED does no work at all (checked before the model is even looked up).
    let mode = std::mem::replace(&mut n.cfg.mode, "DISABLED".into());
    assert_eq!(
        err_of(&eval_result(
            &gw,
            &n,
            "p4",
            eval_body(&d('9'), 32, &[("a1", "x")])
        )),
        pair("permission_denied", "disabled")
    );
    n.cfg.mode = mode;
    // Not idle long enough: the gateway asked too early (settling).
    n.cfg.self_training.idle_after_s = 600;
    assert_eq!(
        err_of(&eval_result(&gw, &n, "p5", basic_eval())),
        pair("resource_exhausted", "not_idle")
    );
    n.cfg.self_training.idle_after_s = 0;
    // The day's minute budget is spent.
    n.idle().spend(&p2pnode::selftrain::local_day(), 180.0);
    assert_eq!(
        err_of(&eval_result(&gw, &n, "p6", basic_eval())),
        pair("resource_exhausted", "not_idle")
    );
    assert!(
        eval_prompts(&ol).is_empty(),
        "a refused eval_job must never reach the backend"
    );
    assert_eq!(
        ol.loaded(),
        vec!["llama3.2:1b".to_string()],
        "an eval must not load or unload a model"
    );
}

#[test]
fn self_training_backend_down_is_unavailable() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[]);
    let mut c = cfg_json(&gw, &ol);
    // A loopback port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    c["ollama_url"] = json!(format!("http://127.0.0.1:{port}"));
    c["self_training"] = json!({"enabled": true});
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    n.cycle().unwrap();
    assert_eq!(
        err_of(&eval_result(&gw, &n, "down", basic_eval())),
        pair("unavailable", "backend unavailable")
    );
}

#[test]
fn self_training_eval_job_runs_and_returns_the_answers() {
    let (gw, ol, n, _) = st_setup();
    let r = eval_result(
        &gw,
        &n,
        "e1",
        eval_body(
            &d('1'),
            64,
            &[("arith_1", "What is 2+2?"), ("str_1", "Reverse abc")],
        ),
    );
    assert_eq!(r["ok"], true, "{r}");
    assert!(r.get("error").is_none());
    let e = &r["eval"];
    assert_eq!(e["model_digest"], d('1'));
    assert_eq!(
        e["outputs"],
        json!([{"id": "arith_1", "text": "echo:What is 2+2?"}, {"id": "str_1", "text": "echo:Reverse abc"}])
    );
    assert!(e["duration_ms"].is_u64());
    let mut keys: Vec<&String> = e.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["duration_ms", "model_digest", "outputs"]);
    // What the backend was asked: the node's own model name, fixed sampling, a token cap, and keep_alive -1 so the
    // eval does not change how long the model stays loaded. No tools, files, format or system prompt.
    let reqs = eval_prompts(&ol);
    assert_eq!(reqs.len(), 2);
    for b in &reqs {
        assert_eq!(b["model"], "llama3.2:1b");
        assert_eq!(
            (b["keep_alive"].clone(), b["stream"].clone()),
            (json!(-1), json!(true))
        );
        assert_eq!(
            b["options"],
            json!({"num_predict": 64, "temperature": 0, "seed": 42})
        );
        let mut k: Vec<&String> = b.as_object().unwrap().keys().collect();
        k.sort();
        assert_eq!(k, ["keep_alive", "model", "options", "prompt", "stream"]);
    }
    // The time spent is booked against the daily budget, and the worker slot is free again.
    assert!(!n.eval_busy());
    assert!(n.idle().minutes() > 0.0);
}

#[test]
fn self_training_answer_is_capped_without_splitting_a_character() {
    let (gw, _ol, n, _) = st_setup();
    // The mock echoes the prompt: about 900 bytes of two-byte characters come back, far over the 400-byte cap.
    let prompt = many("é", 300);
    let r = eval_result(
        &gw,
        &n,
        "cap",
        eval_body(&d('1'), 256, &[("long_1", &prompt)]),
    );
    assert_eq!(r["ok"], true, "{r}");
    let text = r["eval"]["outputs"][0]["text"].as_str().unwrap();
    assert!(!text.contains('\u{fffd}'), "the cut left half a character");
    assert!((396..=400).contains(&text.len()), "{}", text.len());
}

#[test]
fn self_training_one_eval_at_a_time_and_real_work_preempts_it() {
    let (gw, ol, n, _) = st_setup();
    let words = many("word", 120);
    slow_eval(&gw, &ol, &n, "slow", &[("a1", &words)]);
    // A second eval is refused while the first runs.
    assert_eq!(
        err_of(&eval_result(
            &gw,
            &n,
            "second",
            eval_body(&d('1'), 8, &[("a1", "hi")])
        )),
        pair("resource_exhausted", "busy")
    );
    // The heartbeat says why the node is not idle: its own idle job.
    let hb = gw.st.lock().unwrap().heartbeats.last().unwrap()["status"].clone();
    assert_eq!(
        (hb["idle_ready"].clone(), hb["idle_blocked_by"].clone()),
        (json!(false), json!(["idle_work"]))
    );
    // Real work arrives: the eval yields at once and the inference job runs.
    let started = Instant::now();
    let real = many("w", 30);
    gw.send(
        cmd(
            "real",
            "run_inference",
            json!({"job_id": "jr", "model_digest": d('1'), "prompt": real}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| !gw.result("slow").is_null());
    assert_eq!(err_of(&gw.result("slow")), pair("aborted", "preempted"));
    assert!(started.elapsed() < Duration::from_secs(3));
    wait_for(|| has(&gw, "jr", "completed"));
    wait_for(|| !n.eval_busy());
    assert!(
        n.idle().minutes() > 0.0,
        "a preempted eval still counts against the daily budget"
    );
    // Only the first prompt was ever sent for the eval (plus the real job's prompt).
    let prompts: Vec<Value> = eval_prompts(&ol)
        .iter()
        .map(|b| b["prompt"].clone())
        .collect();
    assert_eq!(prompts, vec![json!(words), json!(real)]);
}

#[test]
fn self_training_eval_stops_when_an_idle_condition_is_lost() {
    let (gw, ol, mut n, host) = st_setup();
    n.cfg.self_training.preempt_s = 1; // a full idle probe every 0.5 s
    slow_eval(&gw, &ol, &n, "slow", &[("a1", &many("word", 120))]);
    host.battery
        .store(true, std::sync::atomic::Ordering::SeqCst); // the laptop is unplugged while the eval runs
    let started = Instant::now();
    wait_for(|| !gw.result("slow").is_null());
    assert_eq!(err_of(&gw.result("slow")), pair("aborted", "idle_lost"));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "stopping must fit preempt_s"
    );
}

#[test]
fn self_training_eval_does_not_stop_for_its_own_load() {
    let (gw, ol, mut n, host) = st_setup();
    n.cfg.self_training.preempt_s = 1;
    // The eval itself keeps the processor busy; about 1.5 s of answer means three full probes.
    host.busy_cpu_while_eval
        .store(true, std::sync::atomic::Ordering::SeqCst);
    ol.st.lock().unwrap().chunk_delay = Duration::from_millis(50);
    let r = eval_result(
        &gw,
        &n,
        "own",
        eval_body(&d('1'), 64, &[("a1", &many("w", 30))]),
    );
    assert_eq!(r["ok"], true, "{r}");
}

#[test]
fn self_training_eval_stops_when_its_model_is_unloaded() {
    let (gw, ol, n, _) = st_setup();
    slow_eval(
        &gw,
        &ol,
        &n,
        "slow",
        &[("a1", "one two three four five six"), ("a2", "second task")],
    );
    // An operator, unload_model or memory pressure, while the first task runs.
    ol.st.lock().unwrap().loaded.remove("llama3.2:1b");
    wait_for(|| !gw.result("slow").is_null());
    assert_eq!(
        err_of(&gw.result("slow")),
        pair("aborted", "model_unloaded")
    );
    // SECURITY: the second prompt was never sent; sending it would have made the backend load the model again.
    assert_eq!(eval_prompts(&ol).len(), 1);
}

#[test]
fn self_training_per_task_deadline_ends_a_stalled_backend() {
    let (gw, ol, mut n, _) = st_setup();
    n.eval_task_timeout = Duration::from_millis(200);
    ol.st.lock().unwrap().hang = Duration::from_secs(3); // the backend accepts the request and never answers
    let started = Instant::now();
    let r = eval_result(&gw, &n, "hang", eval_body(&d('1'), 8, &[("a1", "hello")]));
    assert_eq!(err_of(&r), pair("unavailable", "backend unavailable"));
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "the deadline must not wait for the backend"
    );
    wait_for(|| !n.eval_busy());
}

#[test]
fn self_training_backend_error_is_unavailable() {
    let (gw, ol, n, _) = st_setup();
    ol.st.lock().unwrap().gen_status = 500;
    assert_eq!(
        err_of(&eval_result(&gw, &n, "e500", basic_eval())),
        pair("unavailable", "backend unavailable")
    );
    wait_for(|| !n.eval_busy());
    // A line that is not an object is a backend fault too, never an answer.
    {
        let mut s = ol.st.lock().unwrap();
        s.gen_status = 0;
        s.gen_lines = Some(vec!["\"text\"".into()]);
    }
    assert_eq!(
        err_of(&eval_result(&gw, &n, "eline", basic_eval())),
        pair("unavailable", "backend unavailable")
    );
}

#[test]
fn self_training_stops_reading_a_backend_that_ignores_the_token_cap() {
    let (gw, ol, n, _) = st_setup();
    ol.st.lock().unwrap().endless = true;
    let r = eval_result(&gw, &n, "endless", basic_eval());
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["eval"]["outputs"][0]["text"], "x".repeat(400));
    // The node closed the connection after 8 x 400 bytes; the backend's writes then fail (some lines were already
    // in the socket buffers, so the count is a bound, not exact).
    let (sent, ended) = {
        let s = ol.st.lock().unwrap();
        (s.endless_sent.clone(), s.endless_ended.clone())
    };
    wait_for(|| ended.load(std::sync::atomic::Ordering::SeqCst));
    assert!(sent.load(std::sync::atomic::Ordering::SeqCst) < 100_000);
}

#[test]
fn self_training_running_eval_ends_on_shutdown_and_does_not_hold_it() {
    let (gw, ol, n, _) = st_setup();
    ol.st.lock().unwrap().hang = Duration::from_secs(4);
    gw.send(
        cmd("sd", "eval_job", eval_body(&d('1'), 8, &[("a1", "hello")])),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    wait_for(|| n.eval_busy() && !eval_prompts(&ol).is_empty());
    let started = Instant::now();
    n.shutdown();
    assert!(n.drain());
    // Seen on the 100 ms poll, not on the next full probe (2 s with the default preempt_s).
    assert!(!n.eval_busy());
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "the idle worker must not hold shutdown"
    );
    assert_eq!(err_of(&gw.result("sd")), pair("aborted", "shutdown"));
}

#[test]
fn self_training_shutdown_gives_up_on_an_eval_stuck_in_a_slow_probe() {
    // A GPU vendor tool that hangs inside the eval's own idle probe: shutdown waits only its grace period for the
    // eval, as it does for jobs stuck in Ollama, instead of blocking until the tool returns (CWE-400).
    use std::sync::atomic::{AtomicBool, Ordering};
    let (gw, _ol, mut n, _) = st_setup();
    n.set_shutdown_grace(Duration::from_millis(300));
    let caller = std::thread::current().id();
    let stuck = Arc::new(AtomicBool::new(false));
    let s = stuck.clone();
    n.probe_hook = Some(Arc::new(move |p: &mut p2pnode::selftrain::IdleProbe| {
        p.cpu_util_pct = 0.0;
        p.ram_util_pct = 0.0;
        p.temp_c = 0.0;
        p.user_input_known = false;
        p.on_battery = "no";
        // The admission check runs on the test thread; the probe before the first prompt runs on the eval's own.
        if std::thread::current().id() != caller {
            s.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(2));
        }
    }));
    gw.send(cmd("sp", "eval_job", basic_eval()), EnvOpts::default());
    n.cycle().unwrap();
    wait_for(|| stuck.load(Ordering::SeqCst));
    let t0 = Instant::now();
    n.shutdown();
    assert!(!n.drain(), "the stuck eval must be reported as abandoned");
    assert!(
        t0.elapsed() < Duration::from_millis(1500),
        "took {:?}",
        t0.elapsed()
    );
    // Once the probe returns the eval sees the stop flag, ends and frees its slot.
    wait_for(|| !gw.result("sp").is_null());
    assert_eq!(err_of(&gw.result("sp")), pair("aborted", "shutdown"));
    wait_for(|| !n.eval_busy());
}

// ---- NODE-SPEC 3.2 "Model commands": load_model/unload_model on the model worker ----
// Same cases as the Go node's modelwork_test.go and the Python node's tests/test_model_worker.py.

/// A pull node with a 100 GB quota and the model worker running, as the CLI starts it.
fn worker_node() -> (MockGateway, MockOllama, Arc<Node>) {
    let (gw, ol, n) = pull_node(100.0, 0);
    let n = Arc::new(n);
    n.start_model_worker();
    (gw, ol, n)
}

/// The mock's next pull streams `lines` progress lines 50 ms apart, then succeeds.
fn slow_pull(ol: &MockOllama, lines: i64) {
    let mut ev = vec![json!({"status": "pulling manifest"})];
    ev.extend((0..lines).map(|i| pull_layer(&d('a'), 1000, i)));
    ev.push(json!({"status": "success"}));
    let mut s = ol.st.lock().unwrap();
    s.pull_events = Some(ev);
    s.pull_size = 1000;
    s.pull_delay = Duration::from_millis(50);
}

fn pull_cmd(id: &str) -> Value {
    cmd(
        id,
        "load_model",
        json!({"model": {"name": "llama3.1:8b", "digest": d('e')}}),
    )
}

#[test]
fn heartbeats_continue_during_pull() {
    let (gw, ol, n) = worker_node();
    slow_pull(&ol, 30); // about 1.5 s
    n.cycle().unwrap();
    gw.send(pull_cmd("p"), EnvOpts::default());
    let start = Instant::now();
    n.cycle().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the cycle waited for the download"
    );
    let before = gw.st.lock().unwrap().heartbeats.len();
    for _ in 0..3 {
        n.cycle().unwrap();
    }
    assert_eq!(gw.st.lock().unwrap().heartbeats.len(), before + 3);
    assert!(gw.result("p").is_null(), "answered before the pull ended");
    assert!(n.model_busy());
    wait_for(|| !gw.result("p").is_null());
    assert_eq!(gw.result("p")["ok"], true, "{}", gw.result("p"));
    assert!(ol.st.lock().unwrap().loaded.contains("llama3.1:8b"));
    n.shutdown();
}

#[test]
fn model_queue_is_bounded() {
    let (gw, ol, n) = worker_node();
    slow_pull(&ol, 20);
    n.cycle().unwrap();
    gw.send(pull_cmd("p"), EnvOpts::default());
    n.cycle().unwrap();
    // the worker takes "p" off the queue within its 100 ms wait at most
    wait_for(|| {
        ol.st
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r["path"] == "/api/pull")
            || !gw.result("p").is_null()
    });
    let ids: Vec<String> = (0..=p2pnode::node::MAX_MODEL_QUEUE)
        .map(|i| format!("u{i}"))
        .collect();
    for id in &ids {
        gw.send(
            cmd(id, "unload_model", json!({"digest": d('1')})),
            EnvOpts::default(),
        );
    }
    n.cycle().unwrap();
    let r = gw.result(ids.last().unwrap());
    assert_eq!(ecode(&r), "resource_exhausted", "{r}");
    assert_eq!(emsg(&r), "model queue full");
    assert!(n.wait_model_idle(Duration::from_secs(10)));
    assert_eq!(gw.result("p")["ok"], true);
    for id in &ids[..ids.len() - 1] {
        assert!(!gw.result(id).is_null(), "{id}");
    }
    n.shutdown();
}

#[test]
fn shutdown_stops_running_pull() {
    let (gw, ol, n) = worker_node();
    slow_pull(&ol, 200); // about 10 s if it ran to the end
    n.cycle().unwrap();
    gw.send(pull_cmd("p"), EnvOpts::default());
    gw.send(
        cmd("u", "unload_model", json!({"digest": d('1')})),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    std::thread::sleep(Duration::from_millis(300)); // the download is under way
    let start = Instant::now();
    n.shutdown();
    assert!(
        n.wait_model_idle(Duration::from_secs(3)),
        "pull did not stop"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    for id in ["p", "u"] {
        let r = gw.result(id);
        assert_eq!(
            (ecode(&r).as_str(), emsg(&r).as_str()),
            ("unavailable", "shutting down"),
            "{id}: {r}"
        );
    }
    let s = ol.st.lock().unwrap();
    assert!(!s.installed.contains_key("llama3.1:8b") && !s.loaded.contains("llama3.1:8b"));
}

#[test]
fn model_command_after_shutdown_is_refused() {
    let (gw, _ol, n) = worker_node();
    n.cycle().unwrap();
    n.shutdown();
    n.enqueue_model(&pull_cmd("late"));
    assert_eq!(ecode(&gw.result("late")), "unavailable");
    assert!(n.wait_model_idle(Duration::from_secs(1)));
}

#[test]
fn reconcile_does_not_wait_for_a_running_pull() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let mut c = cfg_json(&gw, &ol);
    c["allow_pull"] = json!(true);
    c["max_model_disk_gb"] = json!(100.0);
    c["max_loaded_models"] = json!(1); // so two loaded models are over the cap
    let n = Arc::new(Node::new(config::parse(&c.to_string()).unwrap()).unwrap());
    n.start_model_worker();
    slow_pull(&ol, 30);
    n.cycle().unwrap();
    gw.send(pull_cmd("p"), EnvOpts::default());
    n.cycle().unwrap();
    wait_for(|| {
        ol.st
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r["path"] == "/api/pull")
    }); // past its policy check, holding the model lock
    {
        let mut s = ol.st.lock().unwrap();
        s.loaded.insert("llama3.2:1b".into());
        s.installed.insert("llama3.2:3b".into(), d('2'));
        s.loaded.insert("llama3.2:3b".into());
    }
    // Over the cap of 1 now: reconcile skips this round instead of waiting for the pull.
    let start = Instant::now();
    n.cycle().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "reconcile waited for the pull"
    );
    assert!(
        gw.result("p").is_null(),
        "the pull ended too early for this test"
    );
    assert_eq!(ol.st.lock().unwrap().loaded.len(), 2);
    assert!(n.wait_model_idle(Duration::from_secs(10)));
    n.reconcile();
    assert_eq!(ol.st.lock().unwrap().loaded.len(), 1);
    n.shutdown();
}

// ---- The embed command (src/embed.rs, NODE-SPEC 3.2 "Embeddings"); same cases as the Go node's embed_test.go, the
// Python node's tests/test_embed.py and the TypeScript node's test/embed.test.ts. SECURITY tests: hostile inputs and
// backend answers (CWE-20, CWE-400, CWE-209), the policy parity with run_inference (CWE-284) and the job slot.

fn embed_cmd(id: &str, mut body: Value) -> Value {
    if body.get("request_id").is_none() {
        body["request_id"] = json!(format!("em_{id}"));
    }
    if body.get("model_digest").is_none() {
        body["model_digest"] = json!(d('1'));
    }
    cmd(id, "embed", body)
}
fn embed_reqs(ol: &MockOllama) -> Vec<Value> {
    ol.st
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|r| r["path"] == "/api/embed")
        .map(|r| r["body"].clone())
        .collect()
}
fn unpack(s: &Value, dims: usize) -> Vec<f32> {
    let b = p2pnode::crypto::base64_decode(s.as_str().unwrap()).unwrap();
    assert_eq!(b.len(), 4 * dims);
    b.chunks(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}
/// A node with llama3.2:1b loaded, after one registration cycle; `max_jobs` overrides max_concurrent_jobs.
fn embed_ready(max_jobs: Option<usize>) -> (MockGateway, MockOllama, Node) {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[
        ("llama3.2:1b", d('1')),
        ("llama3.2:3b", d('2')),
        ("random-model:1", d('f')),
    ]);
    let mut c = config::parse(&cfg_json(&gw, &ol).to_string()).unwrap();
    if let Some(m) = max_jobs {
        c.max_concurrent_jobs = m;
    }
    let n = Node::new(c).unwrap();
    ol.set_loaded(&["llama3.2:1b"]);
    n.cycle().unwrap();
    (gw, ol, n)
}
fn embed_answer(gw: &MockGateway, n: &Node, c: Value) -> Value {
    let id = c["command_id"].as_str().unwrap().to_string();
    gw.send(c, EnvOpts::default());
    n.cycle().unwrap();
    wait_for(|| !gw.result(&id).is_null());
    gw.result(&id)
}

#[test]
fn embed_vectors() {
    let (gw, ol, n) = embed_ready(None);
    assert_eq!(
        gw.st.lock().unwrap().caps["features"],
        json!(["embed_v1", "model_info_v1"])
    );
    // NR-9: only the lane this node serves.
    assert_eq!(
        gw.st.lock().unwrap().caps["engines"],
        json!([{"kind": "ollama"}])
    );
    let r = embed_answer(
        &gw,
        &n,
        embed_cmd(
            "e1",
            json!({"input": ["hello", "hi"], "dimensions": 3, "truncate": true, "options": {"context_tokens": 2048}}),
        ),
    );
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["embed"];
    assert_eq!(e["dims"], 3);
    assert_eq!(e["prompt_eval_count"], 2);
    assert_eq!(unpack(&e["vectors_b64"][0], 3), vec![5.0, 0.5, -1.0]);
    assert_eq!(unpack(&e["vectors_b64"][1], 3)[0], 2.0);
    // The node sends the model by its own name and passes only the allowed options.
    assert_eq!(
        embed_reqs(&ol).last().unwrap(),
        &json!({"model": "llama3.2:1b", "input": ["hello", "hi"], "truncate": true, "dimensions": 3, "options": {"num_ctx": 2048}})
    );
    wait_for(|| n.exec.active_jobs() == 0);
}

#[test]
fn embed_refusals() {
    let (gw, ol, n) = embed_ready(None);
    let many: Vec<&str> = vec!["x"; p2pnode::embed::MAX_INPUTS + 1];
    let large = "a".repeat(p2pnode::embed::MAX_INPUT_BYTES + 1);
    for (cid, body, code) in [
        (
            "bad-id",
            json!({"request_id": "has space", "input": ["a"]}),
            "invalid_argument",
        ),
        ("no-input", json!({"input": []}), "invalid_argument"),
        ("string-input", json!({"input": "a"}), "invalid_argument"),
        (
            "empty-item",
            json!({"input": ["a", ""]}),
            "invalid_argument",
        ),
        ("token-ids", json!({"input": [1]}), "invalid_argument"),
        ("too-many", json!({"input": many}), "invalid_argument"),
        ("too-large", json!({"input": [large]}), "invalid_argument"),
        (
            "dims",
            json!({"input": ["a"], "dimensions": 0}),
            "invalid_argument",
        ),
        (
            "dims-bool",
            json!({"input": ["a"], "dimensions": true}),
            "invalid_argument",
        ),
        (
            "dims-fraction",
            json!({"input": ["a"], "dimensions": 2.5}),
            "invalid_argument",
        ),
        (
            "truncate",
            json!({"input": ["a"], "truncate": "yes"}),
            "invalid_argument",
        ),
        (
            "not-loaded",
            json!({"input": ["a"], "model_digest": d('2')}),
            "permission_denied",
        ),
        (
            "not-allowed",
            json!({"input": ["a"], "model_digest": d('f')}),
            "permission_denied",
        ),
        (
            "public-net",
            json!({"input": ["a"], "origin": "public_network"}),
            "permission_denied",
        ),
        (
            "ctx",
            json!({"input": ["a"], "options": {"context_tokens": 1e9}}),
            "invalid_argument",
        ),
    ] {
        let r = embed_answer(&gw, &n, embed_cmd(cid, body));
        assert_eq!(r["ok"], false, "{cid}");
        assert_eq!(ecode(&r), code, "{cid}: {r}");
    }
    assert!(
        embed_reqs(&ol).is_empty(),
        "a refused embed reached the backend"
    );
}

#[test]
fn embed_backend_answer_checked() {
    let (gw, ol, n) = embed_ready(None);
    for (i, (name, reply, status, code)) in [
        (
            "one vector for two inputs",
            Some(json!({"embeddings": [[1, 2]]})),
            0,
            "internal",
        ),
        (
            "unequal lengths",
            Some(json!({"embeddings": [[1, 2], [1]]})),
            0,
            "internal",
        ),
        (
            "does not fit a float32",
            Some(json!({"embeddings": [[1e39, 2], [1, 2]]})),
            0,
            "internal",
        ),
        (
            "empty vectors",
            Some(json!({"embeddings": [[], []]})),
            0,
            "internal",
        ),
        (
            "not a number",
            Some(json!({"embeddings": [[true, 2], [1, 2]]})),
            0,
            "internal",
        ),
        (
            "not a list",
            Some(json!({"embeddings": "x"})),
            0,
            "internal",
        ),
        ("backend error", None, 500, "unavailable"),
        ("fine", Some(json!({"embeddings": [[1, 2], [3, 4]]})), 0, ""),
    ]
    .into_iter()
    .enumerate()
    {
        {
            let mut s = ol.st.lock().unwrap();
            s.embed_reply = reply;
            s.embed_status = status;
        }
        let r = embed_answer(
            &gw,
            &n,
            embed_cmd(&format!("b{i}"), json!({"input": ["a", "b"]})),
        );
        if code.is_empty() {
            assert_eq!(r["ok"], true, "{name}: {r}");
            assert_eq!(r["embed"]["dims"], 2);
            assert_eq!(unpack(&r["embed"]["vectors_b64"][1], 2), vec![3.0, 4.0]);
        } else {
            assert_eq!(r["ok"], false, "{name}");
            assert_eq!(ecode(&r), code, "{name}: {r}");
            // SECURITY: the backend's error is not echoed (CWE-209).
            assert!(!r.to_string().contains("backend failure"), "{name}");
        }
        wait_for(|| n.exec.active_jobs() == 0);
    }
}

#[test]
fn embed_counts_as_job() {
    let (gw, ol, n) = embed_ready(Some(0));
    let r = embed_answer(&gw, &n, embed_cmd("busy", json!({"input": ["a"]})));
    assert_eq!(ecode(&r), "resource_exhausted", "{r}");
    assert!(embed_reqs(&ol).is_empty());
    n.exec.shutdown();
    let r = embed_answer(&gw, &n, embed_cmd("late", json!({"input": ["a"]})));
    assert_eq!(ecode(&r), "unavailable", "{r}");
}

// ---- The model_info command (src/model_info.rs, NODE-SPEC 3.2 "Model metadata"); same cases as the Go node's
// model_info_test.go, the Python node's tests/test_model_info.py and the TypeScript node's test/model_info.test.ts.
// SECURITY tests: the allow-list (CWE-20, CWE-116, CWE-200), policy parity with run_inference (CWE-284), CWE-209.

fn info_cmd(id: &str, mut body: Value) -> Value {
    if body.get("request_id").is_none() {
        body["request_id"] = json!(format!("mi_{id}"));
    }
    if body.get("model_digest").is_none() {
        body["model_digest"] = json!(d('1'));
    }
    cmd(id, "model_info", body)
}

#[test]
fn model_info_record() {
    let (gw, ol, n) = embed_ready(None);
    let r = embed_answer(&gw, &n, info_cmd("i1", json!({})));
    assert_eq!(r["ok"], true, "{r}");
    let mi = &r["model_info"];
    assert_eq!(
        mi["details"],
        json!({"format": "gguf", "family": "llama", "families": ["llama"],
        "parameter_size": "1.2B", "quantization_level": "Q8_0"})
    );
    assert_eq!(
        mi["model_info"],
        json!({"general.architecture": "llama", "general.parameter_count": 1235814432u64,
        "llama.context_length": 131072, "llama.embedding_length": 2048})
    );
    assert_eq!(mi["capabilities"], json!(["completion", "tools"]));
    assert_eq!(mi.as_object().unwrap().len(), 3);
    let show: Vec<Value> = ol
        .st
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|r| r["path"] == "/api/show")
        .map(|r| r["body"].clone())
        .collect();
    assert_eq!(show.last().unwrap(), &json!({"model": "llama3.2:1b"}));
}

#[test]
fn model_info_refusals() {
    let (gw, ol, n) = embed_ready(None);
    for (cid, body, code) in [
        (
            "bad-id",
            json!({"request_id": "has space"}),
            "invalid_argument",
        ),
        (
            "not-loaded",
            json!({"model_digest": d('2')}),
            "permission_denied",
        ),
        (
            "not-allowed",
            json!({"model_digest": d('f')}),
            "permission_denied",
        ),
        (
            "public-net",
            json!({"origin": "public_network"}),
            "permission_denied",
        ),
    ] {
        let r = embed_answer(&gw, &n, info_cmd(cid, body));
        assert_eq!(r["ok"], false, "{cid}: {r}");
        assert_eq!(r["error"]["code"], code, "{cid}: {r}");
    }
    ol.st.lock().unwrap().show_status = 500;
    let r = embed_answer(&gw, &n, info_cmd("down", json!({})));
    assert_eq!(
        r["error"],
        json!({"code": "unavailable", "message": "backend unavailable"})
    );
}

// ---- Instant pickup (node.rs cycle_wait and run, NODE-SPEC 4): the same cases as the Go node's run_hold_test.go.
// Security: a gateway that claims a hold but answers at once with nothing cannot make the node spin, and a held
// heartbeat does not delay shutdown (CWE-400, CWE-835).

/// Runs n.run(false) until enough(heartbeats) holds, then shuts the node down; returns how long the run took.
fn run_until(gw: &MockGateway, n: &Node, enough: impl Fn(usize) -> bool) -> Duration {
    let t0 = Instant::now();
    std::thread::scope(|sc| {
        let h = sc.spawn(|| n.run(false));
        let _guard = StopOnDrop(n);
        let end = Instant::now() + Duration::from_secs(10);
        while !enough(gw.st.lock().unwrap().heartbeats.len()) {
            assert!(Instant::now() < end, "too few heartbeats in 10 s");
            std::thread::sleep(Duration::from_millis(5));
        }
        n.shutdown();
        assert_eq!(h.join().unwrap(), 0);
    });
    t0.elapsed()
}

#[test]
fn run_asks_for_a_hold_and_skips_the_sleep() {
    let (gw, _ol, mut n) = setup();
    n.cfg.heartbeat_interval_s = 0.2;
    {
        let mut g = gw.st.lock().unwrap();
        g.hold = true;
        g.hold_delay = Duration::from_millis(150); // at least half the interval: a real hold
    }
    let took = run_until(&gw, &n, |hb| hb >= 6);
    let g = gw.st.lock().unwrap();
    assert!(
        g.heartbeats.iter().all(|b| b["wait_ms"] == json!(200)),
        "every heartbeat asks for wait_ms 200"
    );
    // Six held heartbeats of 150 ms each with no sleep between them: well under six intervals of 200 ms.
    assert!(
        took < Duration::from_millis(1150),
        "took {took:?}: the node slept between held heartbeats"
    );
}

#[test]
fn run_sleeps_when_the_gateway_does_not_hold() {
    let (gw, _ol, mut n) = setup();
    n.cfg.heartbeat_interval_s = 0.2; // an old gateway: wait_ms is ignored and no held comes back
    let took = run_until(&gw, &n, |hb| hb >= 4);
    assert!(
        took >= Duration::from_millis(550),
        "took {took:?}: no sleep between heartbeats"
    );
}

#[test]
fn run_does_not_spin_on_an_early_held_answer() {
    let (gw, _ol, mut n) = setup();
    n.cfg.heartbeat_interval_s = 0.2;
    gw.st.lock().unwrap().hold = true; // held: true at once, with no command: not a real hold
    let took = run_until(&gw, &n, |hb| hb >= 4);
    assert!(
        took >= Duration::from_millis(550),
        "took {took:?}: the node spun on early held answers"
    );
}

#[test]
fn shutdown_cuts_a_held_heartbeat_short() {
    let (gw, _ol, mut n) = setup();
    n.cfg.heartbeat_interval_s = 5.0;
    {
        let mut g = gw.st.lock().unwrap();
        g.hold = true;
        g.hold_delay = Duration::from_secs(5);
    }
    let n = &n;
    std::thread::scope(|sc| {
        let h = sc.spawn(|| n.run(false));
        let _guard = StopOnDrop(n);
        wait_for(|| !gw.st.lock().unwrap().heartbeats.is_empty());
        std::thread::sleep(Duration::from_millis(200)); // the heartbeat is now held by the gateway
        let t0 = Instant::now();
        n.shutdown();
        assert_eq!(h.join().unwrap(), 0);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "shutdown waited for the held heartbeat"
        );
    });
}

#[test]
fn cycle_and_once_never_ask_for_a_hold() {
    let (gw, _ol, n) = setup();
    {
        let mut g = gw.st.lock().unwrap();
        g.hold = true;
        g.hold_delay = Duration::from_secs(2);
    }
    n.cycle().unwrap();
    assert_eq!(n.run(true), 0);
    let g = gw.st.lock().unwrap();
    assert!(g.heartbeats.len() >= 2);
    assert!(g.heartbeats.iter().all(|b| b.get("wait_ms").is_none()));
}

#[test]
fn wait_ms_is_the_interval_capped() {
    use p2pnode::node::{wait_ms, MAX_WAIT_MS};
    assert_eq!(wait_ms(0.2), 200);
    assert_eq!(wait_ms(1.0), 1000);
    assert_eq!(wait_ms(5.0), 5000);
    assert_eq!(wait_ms(30.0), MAX_WAIT_MS);
    assert_eq!(MAX_WAIT_MS, 10_000);
    assert_eq!(wait_ms(0.0004), 0);
}

/// NODE-SPEC 7: the node reports its own job limits in its capabilities, so the gateway sends no more work than it
/// would accept.
#[test]
fn capabilities_report_the_job_limits() {
    let (gw, _ol, mut n) = setup();
    n.cfg.max_concurrent_jobs = 3;
    n.cfg.rate_limit_per_min = 90;
    n.cycle().unwrap();
    assert_eq!(
        gw.st.lock().unwrap().caps["limits"],
        json!({"max_concurrent_jobs": 3, "rate_limit_per_min": 90})
    );
}

/// A dead backend (the breaker in src/breaker.rs is open) makes run_inference fail at once with "unavailable", so
/// the gateway fails over at once instead of reading a misleading not_loaded. Security: bounded waits (CWE-400).
#[test]
fn run_inference_is_unavailable_while_the_backend_is_down() {
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let mut c = cfg_json(&gw, &ol);
    // A loopback port nothing listens on: every backend connect is refused, like a backend that died.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    c["ollama_url"] = json!(format!("http://127.0.0.1:{port}"));
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    let _ = n.cycle(); // registers; its backend calls get no answer and open the breaker
    assert!(n.ollama.down(), "the breaker did not open");
    let env = gw.envelope(
        &cmd(
            "c1",
            "run_inference",
            json!({"job_id": "j1", "model_digest": d('1'), "prompt": "x"}),
        ),
        EnvOpts::default(),
    );
    let t0 = Instant::now();
    n.handle_envelope(&env);
    assert_eq!(
        gw.result("c1")["error"],
        json!({"code": "unavailable", "message": "backend unreachable"})
    );
    assert_eq!(last(&gw, "j1")["error"]["code"], "unavailable");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "the refusal took {:?}",
        t0.elapsed()
    );
}

/// NODE-SPEC 9.1: every command is recorded with its outcome, an unverified envelope only as "unverified", no prompt
/// or argument other than a tool path is kept (CWE-200), and GET /activity is served on loopback (other methods 405).
#[test]
fn activity_list_records_commands_and_is_served() {
    use std::io::{Read, Write};
    let gw = MockGateway::new();
    let ol = MockOllama::new(&[("llama3.2:1b", d('1'))]);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut c = cfg_json(&gw, &ol);
    c["status_listen"] = json!(format!("127.0.0.1:{port}"));
    let n = Node::new(config::parse(&c.to_string()).unwrap()).unwrap();
    assert_eq!(n.run(true), 0);
    let other = SigningKey::from_bytes(&rand_bytes(32).try_into().unwrap());
    gw.send(cmd("ok1", "health_check", json!({})), EnvOpts::default());
    gw.send(
        cmd("bad", "health_check", json!({})),
        EnvOpts {
            key: Some(other),
            ..Default::default()
        },
    );
    gw.send(
        cmd("sh", "exec_shell", json!({"cmd": "SECRET-ARG"})),
        EnvOpts::default(),
    );
    gw.send(
        cmd(
            "inf",
            "run_inference",
            json!({"job_id": "j1", "model_digest": d('9'), "prompt": "SECRET-PROMPT"}),
        ),
        EnvOpts::default(),
    );
    n.cycle().unwrap();
    let req = |line: &str| -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(format!("{line} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let resp = req("GET /activity?limit=10");
    let one = req("GET /activity?limit=1");
    let post = req("POST /activity");
    n.stop_handle()
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(post.starts_with("HTTP/1.1 405"), "{post}");
    let raw = resp.split("\r\n\r\n").nth(1).unwrap();
    // SECURITY: no prompt or other argument reaches the list (CWE-200).
    assert!(!raw.contains("SECRET"), "{raw}");
    let doc: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(doc["object"], "list");
    let by: HashMap<String, Value> = doc["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["command"].as_str().unwrap().to_string(), e.clone()))
        .collect();
    assert_eq!(by["health_check"]["outcome"], "ok", "{doc}");
    assert_eq!(by["unverified"]["outcome"], "refused");
    assert_eq!(by["unverified"]["code"], "unauthenticated");
    assert_eq!(by["exec_shell"]["outcome"], "refused");
    assert_eq!(by["run_inference"]["outcome"], "refused");
    let one: Value = serde_json::from_str(one.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(one["data"].as_array().unwrap().len(), 1);
}
