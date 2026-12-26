//! Unit tests driven by the shared cross-language vectors (../spec/vectors.json).
use p2pnode::compression::{compress_b64, decompress_b64};
use p2pnode::config;
use p2pnode::crypto::*;
use p2pnode::executor::{
    backend_timings, output_token_limit, prepare_prompt, RateLimiter, BACKEND_TIMING_FIELDS,
    MAX_TIMING_NS,
};
use p2pnode::models::*;
use p2pnode::policy::*;
use serde_json::{json, Value};

fn vectors() -> Value {
    let p = format!("{}/../spec/vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn peer_id_and_auth_vectors() {
    let v = vectors();
    let id =
        Identity::new(&hex::decode(v["peer_id"]["seed_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        hex::encode(id.public),
        v["peer_id"]["public_key_hex"].as_str().unwrap()
    );
    assert_eq!(id.peer_id, v["peer_id"]["peer_id"].as_str().unwrap());
    let a = &v["auth"];
    let cn = hex::decode(a["client_nonce_hex"].as_str().unwrap()).unwrap();
    let sn = hex::decode(a["server_nonce_hex"].as_str().unwrap()).unwrap();
    let sb = auth_bytes(&cn, &sn, a["gateway_id"].as_str().unwrap());
    assert_eq!(hex::encode(&sb), a["signed_bytes_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(id.sign(&sb)),
        a["signature_hex"].as_str().unwrap()
    );
}

/// NODE-SPEC 3.1 parsing, shared with the other four nodes (vectors "envelope_cases"): each malformed field has its
/// own error code, the TTL difference can't overflow, and the replay cache keys on the decoded nonce, so re-cased hex
/// can't replay an envelope (CWE-294).
#[test]
fn envelope_cases() {
    let ec = &vectors()["envelope_cases"];
    let pubk = hex::decode(ec["gateway_public_key_hex"].as_str().unwrap()).unwrap();
    let gid = ec["gateway_id"].as_str().unwrap();
    let now = ec["now"].as_i64().unwrap();
    let with = |set: &Value, remove: &[Value]| {
        let mut env = ec["base"].clone();
        let m = env.as_object_mut().unwrap();
        for (k, x) in set.as_object().unwrap() {
            m.insert(k.clone(), x.clone());
        }
        for k in remove {
            m.remove(k.as_str().unwrap());
        }
        env
    };
    let mut failed = Vec::new();
    for c in ec["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let got = std::panic::catch_unwind(|| {
            let ver = EnvelopeVerifier::new(gid, &pubk);
            if c.get("first").is_some() {
                assert!(
                    ver.verify(&with(&c["first"], &[]), now).is_ok(),
                    "first envelope refused"
                );
            }
            match ver.verify(&with(&c["set"], c["remove"].as_array().unwrap()), now) {
                Ok(cmd) if cmd["type"] == "health_check" => "ok".to_string(),
                Ok(_) => "wrong command".to_string(),
                Err(e) => e.to_string(),
            }
        })
        .unwrap_or_else(|_| "panic".to_string());
        if got != c["expect"].as_str().unwrap() {
            failed.push(format!("{name}: got {got}, want {}", c["expect"]));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn envelope_vector_and_failures() {
    let v = &vectors()["envelope"];
    let pubk = hex::decode(v["gateway_public_key_hex"].as_str().unwrap()).unwrap();
    let mk = || {
        json!({"payload_b64": v["payload_b64"], "signature_hex": v["signature_hex"], "gateway_id": v["gateway_id"],
        "issued_at_unix": 1000, "expires_at_unix": 1100, "nonce_hex": v["nonce_hex"]})
    };
    let nonce = hex::decode(v["nonce_hex"].as_str().unwrap()).unwrap();
    let payload = base64_decode(v["payload_b64"].as_str().unwrap()).unwrap();
    assert_eq!(
        hex::encode(envelope_bytes("gw-1", 1000, 1100, &nonce, &payload)),
        v["signed_bytes_hex"].as_str().unwrap()
    );
    let ver = EnvelopeVerifier::new("gw-1", &pubk);
    let cmd = ver.verify(&mk(), 1010).unwrap();
    assert_eq!(cmd["type"], "health_check");
    assert_eq!(ver.verify(&mk(), 1010).unwrap_err(), "replay");
    let code = |m: fn(&mut Value), now: i64, gid: &str| {
        let mut e = mk();
        m(&mut e);
        EnvelopeVerifier::new(gid, &pubk)
            .verify(&e, now)
            .err()
            .unwrap_or("none")
    };
    assert_eq!(code(|_| {}, 1010, "other"), "untrusted_gateway");
    assert_eq!(code(|_| {}, 1100, "gw-1"), "expired");
    assert_eq!(code(|_| {}, 900, "gw-1"), "from_future");
    assert_eq!(
        code(|e| e["expires_at_unix"] = json!(1500), 1010, "gw-1"),
        "ttl_too_long"
    );
    assert_eq!(
        code(
            |e| e["signature_hex"] = json!("00".repeat(64)),
            1010,
            "gw-1"
        ),
        "bad_signature"
    );
    assert_eq!(
        code(|e| e["payload_b64"] = json!("e30="), 1010, "gw-1"),
        "bad_signature"
    );
    assert_eq!(
        code(|e| e["nonce_hex"] = json!("zz"), 1010, "gw-1"),
        "invalid_argument"
    );
}

#[test]
fn policy_vectors() {
    for c in vectors()["policy"].as_array().unwrap() {
        let got = authorize(
            &Policy::from_value(&c["policy"]),
            &PRequest::from_value(&c["request"]),
            &PState::from_value(&c["state"]),
        );
        assert_eq!(got, c["expect"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn catalog_and_select_vectors() {
    let v = vectors();
    let cat = v["default_catalog"].as_array().unwrap();
    assert_eq!(cat.len(), DEFAULT_CATALOG.len());
    for (a, b) in cat.iter().zip(DEFAULT_CATALOG.iter()) {
        assert_eq!(
            (
                a["name"].as_str().unwrap(),
                a["params_b"].as_f64().unwrap(),
                a["size_gb"].as_f64().unwrap()
            ),
            (b.name, b.params_b, b.size_gb)
        );
    }
    for c in v["select"].as_array().unwrap() {
        let h = &c["hardware"];
        let hw = Hardware {
            cpu_cores: h["cpu_cores"].as_u64().unwrap() as usize,
            ram_gb: h["ram_gb"].as_f64().unwrap(),
            gpus: h["gpus"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|g| Gpu {
                    vendor: String::new(),
                    model: String::new(),
                    vram_gb: g["vram_gb"].as_f64().unwrap(),
                    free_gb: 0.0,
                    util_pct: 0.0,
                    temp_c: 0.0,
                    ..Default::default()
                })
                .collect(),
        };
        let want: Vec<String> = c["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            select_models(
                &hw,
                &DEFAULT_CATALOG,
                c["max_models"].as_u64().unwrap() as usize
            ),
            want,
            "{}",
            c["name"]
        );
    }
}

#[test]
fn compression_vectors() {
    let c = &vectors()["compression"];
    let out = decompress_b64(c["gzip_b64"].as_str().unwrap(), 1 << 20).unwrap();
    assert_eq!(
        String::from_utf8(out.clone()).unwrap(),
        c["plain_utf8"].as_str().unwrap()
    );
    assert_eq!(sha256_hex(&out), c["plain_sha256"].as_str().unwrap());
    assert_eq!(decompress_b64(&compress_b64(b"abc"), 10).unwrap(), b"abc");
    assert!(decompress_b64(
        c["bomb_gzip_b64"].as_str().unwrap(),
        c["bomb_limit"].as_u64().unwrap() as usize
    )
    .is_err());
    assert!(decompress_b64("!!!", 10).is_err());
    assert!(decompress_b64("bm90Z3ppcA==", 10).is_err());
}

#[test]
fn prepare_prompt_rules() {
    let mut f = json!({"name": "a.txt", "gzip_b64": compress_b64(b"filedata"), "sha256": sha256_hex(b"filedata")});
    let out = prepare_prompt(&json!({"prompt": "hi", "files": [f.clone()]}), 1000, 500).unwrap();
    assert!(out.starts_with("hi") && out.contains("filedata"));
    f["sha256"] = json!("0".repeat(64));
    assert!(prepare_prompt(&json!({"prompt": "hi", "files": [f]}), 1000, 500).is_err());
    assert!(prepare_prompt(&json!({"prompt": "x".repeat(600)}), 1000, 500).is_err());
    assert!(prepare_prompt(&json!({"prompt": "  "}), 1000, 500).is_err());
}

#[test]
fn rate_limiter_refills() {
    use std::sync::{Arc, Mutex};
    let now = Arc::new(Mutex::new(0.0f64));
    let n2 = now.clone();
    let r = RateLimiter::new(2, Some(Box::new(move || *n2.lock().unwrap())));
    assert!(r.allow() && r.allow() && !r.allow());
    *now.lock().unwrap() = 30.0;
    assert!(r.allow());
}

#[test]
fn config_validation() {
    let good = format!(
        r#"{{"node_name":"n","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":"{}"}}"#,
        "a".repeat(64)
    );
    let c = config::parse(&good).unwrap();
    assert_eq!(c.max_loaded_models, 2);
    let bads = [
        "{}".to_string(),
        "not json".to_string(),
        good.replace("http://x", "ftp://x"),
        good.replace(&"a".repeat(64), "zz"),
        good.replace('}', r#","mode":"X"}"#),
        good.replace('}', r#","rate_limit_per_min":0}"#),
        good.replace('}', r#","tls":{"pin_sha256":"abc"}}"#),
    ];
    for b in bads {
        assert!(config::parse(&b).is_err(), "accepted {b}");
    }
}

#[test]
fn parse_nvidia_smi_rows() {
    let g = parse_nvidia_smi("NVIDIA RTX 4090, 24564, 20000, 12, 45\ngarbage\n");
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].vram_gb.round() as i64, 24);
    assert_eq!(g[0].temp_c, 45.0);
}

const ROCM: &str = "device,Card Series,Card Model,Card Vendor,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),Temperature (Sensor edge) (C)\ncard0,Radeon RX 7900 XTX,0x744c,Advanced Micro Devices,25753026560,1073741824,7,41\ngarbage,x\n";
const WMI: &str = "AMD Radeon RX 6800|4293918720|Advanced Micro Devices, Inc.|31.0.1\nMicrosoft Basic Display Adapter|0|Microsoft|10\n";

#[test]
fn rocm_smi_parse_mocked() {
    let g = parse_rocm_smi(ROCM);
    assert_eq!(g.len(), 1);
    assert_eq!(
        (
            g[0].vendor.as_str(),
            g[0].backend.as_str(),
            g[0].model.as_str()
        ),
        ("amd", "rocm", "Radeon RX 7900 XTX")
    );
    assert_eq!(
        (g[0].vram_gb.round() as i64, g[0].free_gb.round() as i64),
        (24, 23)
    );
    assert_eq!((g[0].util_pct, g[0].temp_c), (7.0, 41.0));
    assert!(parse_rocm_smi("").is_empty() && parse_rocm_smi("a,b\n1,2\n").is_empty());
}

#[test]
fn wmi_parse_and_vendor_neutral_helpers() {
    let g = parse_wmi(WMI);
    assert_eq!(g.len(), 1);
    assert_eq!(
        (
            g[0].vendor.as_str(),
            g[0].backend.as_str(),
            g[0].driver.as_str()
        ),
        ("amd", "directml", "31.0.1")
    );
    let v: Vec<&str> = ["NVIDIA RTX", "Radeon RX", "Intel Arc", "Apple M2", "x"]
        .iter()
        .map(|s| vendor_from_text(s))
        .collect();
    assert_eq!(v, ["nvidia", "amd", "intel", "apple", "other"]);
    assert_eq!(
        (default_backend("amd"), default_backend("intel")),
        ("rocm", "vulkan")
    );
    let a = apple_gpu("macos", "aarch64", 16.0);
    assert_eq!((a[0].backend.as_str(), a[0].vram_gb), ("metal", 12.0));
    assert!(apple_gpu("linux", "x86_64", 16.0).is_empty());
}

/// enroll_token_file: read from its own file; malformed or missing files fail closed (CWE-798, CWE-113).
#[test]
fn enroll_token_file_rules() {
    let dir = std::env::temp_dir().join(format!("p2pnode-enroll-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let w = |name: &str, s: &str| {
        let p = dir.join(name);
        std::fs::write(&p, s).unwrap();
        p
    };
    assert_eq!(
        config::read_enroll_token(std::path::Path::new("")).unwrap(),
        ""
    );
    assert_eq!(
        config::read_enroll_token(&w("ok", "  enroll-token-0123456789\n")).unwrap(),
        "enroll-token-0123456789"
    );
    for (n, bad) in [
        ("short", "short"),
        ("space", "enroll token 0123456789"),
        ("nl", "enroll-token-0123\r\nX-Evil: 1"),
    ] {
        assert!(
            config::read_enroll_token(&w(n, bad)).is_err(),
            "{n} accepted"
        );
    }
    assert!(config::read_enroll_token(&dir.join("missing")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// --- ollama_url policy (NODE-SPEC 10.1, SSRF defence CWE-918) ---
#[test]
fn ollama_url_vectors() {
    let v = vectors();
    for c in v["ollama_url"]["urls"].as_array().unwrap() {
        let url = c["url"].as_str().unwrap();
        let allow = c["allow_remote"].as_bool().unwrap();
        let ok = p2pnode::netpolicy::check_url(url, allow).is_ok();
        assert_eq!(ok, c["expect"] == "ok", "{url} allow_remote={allow}");
    }
}

#[test]
fn ollama_address_vectors() {
    let v = vectors();
    for c in v["ollama_url"]["addresses"].as_array().unwrap() {
        let ip: std::net::IpAddr = c["ip"].as_str().unwrap().parse().unwrap();
        let got = p2pnode::netpolicy::address_allowed(
            ip,
            c["scheme"].as_str().unwrap(),
            c["allow_remote"].as_bool().unwrap(),
        );
        assert_eq!(got, c["expect"] == "allow", "{c}");
    }
}

#[test]
fn ollama_resolver_filters_metadata() {
    use std::net::SocketAddr;
    let meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:11434".parse().unwrap();
    assert!(p2pnode::netpolicy::filter_addrs(vec![meta], "http", false).is_err());
    assert_eq!(
        p2pnode::netpolicy::filter_addrs(vec![meta, local], "http", false).unwrap(),
        vec![local]
    );
}

#[test]
fn config_rejects_metadata_ollama_url() {
    let base = format!(
        r#"{{"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"{}""#,
        "0".repeat(64)
    );
    assert!(p2pnode::config::parse(&format!(
        r#"{base},"ollama_url":"http://169.254.169.254"}}"#
    ))
    .is_err());
    assert!(p2pnode::config::parse(&format!(
        r#"{base},"ollama_url":"https://8.8.8.8","ollama_allow_remote":"yes"}}"#
    ))
    .is_err());
    let c = p2pnode::config::parse(&format!(
        r#"{base},"ollama_url":"https://8.8.8.8","ollama_allow_remote":true}}"#
    ))
    .unwrap();
    assert!(c.ollama_allow_remote);
}

// --- Windows CPU utilisation math (NODE-SPEC 8.1) ---
#[test]
fn cpu_util_windows_vectors() {
    let v = vectors();
    let t = |x: &Value| CpuTimes {
        idle: x["idle"].as_u64().unwrap(),
        kernel: x["kernel"].as_u64().unwrap(),
        user: x["user"].as_u64().unwrap(),
    };
    for c in v["cpu_util_windows"].as_array().unwrap() {
        let got = cpu_util_from_times(t(&c["prev"]), t(&c["cur"])).unwrap_or(-1.0);
        assert!(
            (got - c["expect"].as_f64().unwrap()).abs() < 1e-9,
            "{}",
            c["name"]
        );
    }
}

#[test]
fn cpu_sampler_keeps_last_and_throttles() {
    use std::time::{Duration, Instant};
    let mut s = CpuSampler::new();
    let t0 = Instant::now();
    let ct = |i, k, u| {
        Some(CpuTimes {
            idle: i,
            kernel: k,
            user: u,
        })
    };
    assert_eq!(s.pct(t0, || ct(0, 0, 0)), 0.0);
    assert_eq!(
        s.pct(t0 + Duration::from_millis(100), || panic!(
            "must not sample"
        )),
        0.0
    );
    assert_eq!(s.pct(t0 + Duration::from_secs(2), || ct(50, 80, 20)), 50.0);
    assert_eq!(s.pct(t0 + Duration::from_secs(4), || ct(40, 90, 20)), 50.0);
    assert_eq!(s.pct(t0 + Duration::from_secs(6), || ct(90, 190, 20)), 50.0);
}

/// Live check of the Windows `GetSystemTimes` path: with every core busy the node reports a real value.
#[cfg(windows)]
#[test]
fn windows_cpu_util_live() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let _ = cpu_util_pct();
    let stop = Arc::new(AtomicBool::new(false));
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let hs: Vec<_> = (0..n)
        .map(|_| {
            let s = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !s.load(Ordering::Relaxed) {
                    x = x.wrapping_add(1);
                }
                x
            })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let got = cpu_util_pct();
    stop.store(true, Ordering::Relaxed);
    for h in hs {
        let _ = h.join();
    }
    eprintln!("cpu_util_pct with all cores busy: {got:.1}");
    assert!(got > 10.0 && got <= 100.0, "cpu_util_pct = {got}");
}

// --- Output-token cap (NODE-SPEC 7, vectors max_tokens; CWE-770) ---
#[test]
fn max_tokens_vectors() {
    let v = vectors();
    let cases = v["max_tokens"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let got = output_token_limit(&c["options"], c["limit"].as_u64().unwrap());
        if c["expect"] == "invalid_argument" {
            assert!(got.is_err(), "{}: {got:?}", c["name"]);
        } else {
            assert_eq!(got, Ok(c["expect"].as_u64().unwrap()), "{}", c["name"]);
        }
    }
    assert_eq!(output_token_limit(&Value::Null, 7), Ok(7));
    for bad in [json!([]), json!("x"), json!(3)] {
        assert!(output_token_limit(&bad, 7).is_err(), "{bad}");
    }
}

#[test]
fn meminfo_vectors() {
    use p2pnode::mem::{parse_meminfo, parse_vm_stat, ram_reading};
    let v = vectors();
    let m = &v["meminfo"];
    for c in m["linux"].as_array().unwrap() {
        let e = &c["expect"];
        assert_eq!(
            parse_meminfo(c["text"].as_str().unwrap()),
            (
                e["total_bytes"].as_i64().unwrap(),
                e["available_bytes"].as_i64().unwrap()
            ),
            "linux {}",
            c["name"]
        );
    }
    for c in m["vm_stat"].as_array().unwrap() {
        assert_eq!(
            parse_vm_stat(c["text"].as_str().unwrap()),
            c["expect_available_bytes"].as_i64().unwrap(),
            "vm_stat {}",
            c["name"]
        );
    }
    for c in m["reading"].as_array().unwrap() {
        let (p, a) = ram_reading(
            c["total_bytes"].as_i64().unwrap(),
            c["available_bytes"].as_i64().unwrap(),
        );
        let e = &c["expect"];
        assert!(
            (p - e["ram_util_pct"].as_f64().unwrap()).abs() < 1e-9,
            "reading {}",
            c["name"]
        );
        assert_eq!(a, e["available_bytes"].as_i64().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn ram_status_live_and_mem_free() {
    use p2pnode::mem::{mem_free_bytes, ram_status};
    let (p, a) = ram_status(16 << 30);
    assert!((a == -1 && p == 0.0) || (a > 0 && (0.0..=100.0).contains(&p)));
    let g = |backend: &str, free_gb: f64| Gpu {
        backend: backend.into(),
        free_gb,
        ..Default::default()
    };
    let gpus = [
        g("cuda", 2.0),
        g("rocm", 1.0),
        g("metal", 8.0),
        g("directml", 4.0),
    ];
    assert_eq!(mem_free_bytes(1000, 0, &gpus), 1000 + (3 << 30)); // static VRAM values are not counted
    assert_eq!(mem_free_bytes(1000, 600, &[]), 600); // capped at the reported RAM (memory-limited Ollama)
    assert_eq!(mem_free_bytes(-1, 600, &gpus), -1);
}

/// CPU, GPU and temperature limits: never negative; a value above any reading becomes the bound (CWE-1284).
#[test]
fn config_load_limits_bounded() {
    let base = format!(
        r#"{{"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"{}""#,
        "0".repeat(64)
    );
    for (key, top) in [
        ("max_cpu_util_pct", 100.0),
        ("max_gpu_util_pct", 100.0),
        ("max_temp_c", 110.0),
    ] {
        let get = |v: &str| {
            config::parse(&format!(r#"{base},"{key}":{v}}}"#)).map(|c| match key {
                "max_cpu_util_pct" => c.max_cpu_util_pct,
                "max_gpu_util_pct" => c.max_gpu_util_pct,
                _ => c.max_temp_c,
            })
        };
        assert_eq!(get("0").unwrap(), 0.0, "{key}");
        assert_eq!(get("80.5").unwrap(), 80.5, "{key}");
        assert_eq!(get("950").unwrap(), top, "{key}");
        for bad in ["-1", r#""90""#, "true", "[90]"] {
            assert!(get(bad).is_err(), "{key} {bad}");
        }
    }
}

#[test]
fn config_max_ram_util_pct() {
    let base = format!(
        r#"{{"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"{}""#,
        "0".repeat(64)
    );
    assert_eq!(
        config::parse(&format!("{base}}}"))
            .unwrap()
            .max_ram_util_pct,
        95.0
    );
    for ok in ["100", "1.5", "1"] {
        assert!(
            config::parse(&format!(r#"{base},"max_ram_util_pct":{ok}}}"#)).is_ok(),
            "{ok}"
        );
    }
    // null means "not set" in the Rust config (as in Go and C++), so it keeps the default of 95.
    assert_eq!(
        config::parse(&format!(r#"{base},"max_ram_util_pct":null}}"#))
            .unwrap()
            .max_ram_util_pct,
        95.0
    );
    for bad in ["0", "0.5", "101", "-1", r#""90""#, "true", "[90]"] {
        assert!(
            config::parse(&format!(r#"{base},"max_ram_util_pct":{bad}}}"#)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn config_max_output_tokens() {
    let base = format!(
        r#"{{"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"{}""#,
        "0".repeat(64)
    );
    let c = config::parse(&format!("{base}}}")).unwrap();
    assert_eq!(c.max_output_tokens, 4096);
    let c = config::parse(&format!(r#"{base},"max_output_tokens":256}}"#)).unwrap();
    assert_eq!(c.max_output_tokens, 256);
    for bad in ["0", "-1", "1.5", r#""4096""#, "true", "1048577", "[4096]"] {
        assert!(
            config::parse(&format!(r#"{base},"max_output_tokens":{bad}}}"#)).is_err(),
            "{bad}"
        );
    }
}

// ---- NODE-SPEC 11: lifecycle (vectors "backoff") ----
#[test]
fn backoff_vectors() {
    use p2pnode::lifecycle::*;
    let v = vectors();
    let b = &v["backoff"];
    for c in b["delay"].as_array().unwrap() {
        let got = backoff_delay(c["backoff_s"].as_f64().unwrap(), c["r"].as_f64().unwrap());
        assert!((got - c["delay_s"].as_f64().unwrap()).abs() < 1e-9, "{c}");
    }
    for c in b["next"].as_array().unwrap() {
        assert_eq!(
            next_backoff(c["backoff_s"].as_f64().unwrap()),
            c["next_s"].as_f64().unwrap()
        );
    }
    for c in b["retry"].as_array().unwrap() {
        assert_eq!(
            retryable(c["status"].as_u64().unwrap() as u16),
            c["retry"].as_bool().unwrap(),
            "{c}"
        );
    }
    assert_eq!(ATTEMPTS as u64, b["attempts"].as_u64().unwrap());
    assert_eq!(
        RETRY_DELAYS_S.to_vec(),
        b["retry_delays_s"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_f64().unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(SHUTDOWN_GRACE_S, b["shutdown_grace_s"].as_f64().unwrap());
    for _ in 0..200 {
        let d = jittered(60.0);
        assert!((30.0..60.0).contains(&d), "{d}");
    }
}

#[test]
fn send_with_retry_is_bounded_and_final_on_4xx() {
    use p2pnode::http::HttpErr;
    use p2pnode::lifecycle::send_with_retry;
    let run = |statuses: &[u16], stopping: bool| -> (u16, usize) {
        let mut calls = 0;
        let r = send_with_retry(
            || {
                calls += 1;
                match statuses.get(calls - 1) {
                    Some(0) => Err(HttpErr::Other("connection refused".into())),
                    Some(s) => Err(HttpErr::Status(*s)),
                    None => Ok(()),
                }
            },
            || stopping,
        );
        let s = match r {
            Ok(()) => 200,
            Err(e) => p2pnode::lifecycle::status_of(&e),
        };
        (s, calls)
    };
    assert_eq!(run(&[503], false), (200, 2));
    assert_eq!(run(&[0, 429], false), (200, 3));
    assert_eq!(run(&[503, 503, 503], false), (503, 3));
    assert_eq!(run(&[404], false), (404, 1));
    assert_eq!(run(&[401], false), (401, 1));
    assert_eq!(run(&[503], true), (503, 1));
}

/// platform_file (NODE-SPEC section 10): every node accepts and refuses the same files.
/// Security: oversized and malformed records fail closed at start-up (CWE-20, CWE-770).
#[test]
fn platform_file_vectors() {
    let v = vectors();
    let cases = v["platform_file"]
        .as_array()
        .expect("platform_file vectors");
    assert!(!cases.is_empty());
    let dir = std::env::temp_dir().join(format!("p2pnode-platform-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (i, c) in cases.iter().enumerate() {
        let p = dir.join(format!("p{i}.json"));
        std::fs::write(&p, c["content"].as_str().unwrap()).unwrap();
        let got = config::read_platform(&p);
        if c["ok"].as_bool().unwrap() {
            assert!(matches!(got, Ok(Some(_))), "{} refused", c["name"]);
        } else {
            assert!(got.is_err(), "{} accepted", c["name"]);
        }
    }
    assert!(config::read_platform(std::path::Path::new(""))
        .unwrap()
        .is_none());
    assert!(config::read_platform(&dir.join("missing")).is_err());
}

// ---- NODE-SPEC 4.1: model disk quota (vectors "pull_quota") ----
#[test]
fn pull_quota_vectors() {
    use p2pnode::pull_quota::PullQuota;
    let v = vectors();
    let cases = v["pull_quota"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for c in cases {
        let mut q = PullQuota::new(
            c["quota_bytes"].as_i64().unwrap(),
            c["used_bytes"].as_i64().unwrap(),
        );
        let mut got = q.start();
        let mut stop: i64 = -1;
        if got.is_empty() {
            for (i, ev) in c["events"].as_array().unwrap().iter().enumerate() {
                got = q.feed(ev);
                if !got.is_empty() {
                    stop = i as i64;
                    break;
                }
            }
        }
        if got.is_empty() {
            got = q.finish(c["used_after"].as_i64().expect("vector has used_after"));
        }
        let want = match c["expect"].as_str().unwrap() {
            "ok" => "",
            w => w,
        };
        assert_eq!(got, want, "{}", c["name"]);
        assert_eq!(
            stop,
            c["stop_at"].as_i64().unwrap_or(-1),
            "{} stop_at",
            c["name"]
        );
    }
}

#[test]
fn pull_quota_sizes_and_config() {
    use p2pnode::pull_quota::*;
    assert_eq!(quota_bytes(1.5), 1610612736);
    assert_eq!(quota_bytes(0.0), 0);
    // SECURITY: a hostile size never wraps or goes negative before the i64 conversion (CWE-190).
    for (in_, want) in [
        (json!(10), 10),
        (json!(-5), 0),
        (json!(true), 0),
        (json!("9"), 0),
        (json!(null), 0),
        (json!(2.7), 2),
        (json!(1e300), 1i64 << 51),
    ] {
        assert_eq!(cap_size(&in_), want, "{in_}");
    }
    assert_eq!(used_bytes(vec![1i64 << 51; 5000]), 1i64 << 62);
    assert_eq!(used_bytes(vec![10, -3, 2]), 12);
    let good = format!(
        r#"{{"node_name":"n","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":"{}"}}"#,
        "a".repeat(64)
    );
    assert_eq!(config::parse(&good).unwrap().max_model_disk_gb, 0.0);
    for ok in ["2.5", "1048576"] {
        let c =
            config::parse(&good.replace('}', &format!(r#","max_model_disk_gb":{ok}}}"#))).unwrap();
        assert_eq!(c.max_model_disk_gb, ok.parse::<f64>().unwrap());
    }
    // SECURITY: a typo must not silently lift or break the quota (CWE-1287).
    for bad in ["-1", "1048577", r#""10""#, "true", "[10]", "{}"] {
        let b = good.replace('}', &format!(r#","max_model_disk_gb":{bad}}}"#));
        assert!(config::parse(&b).is_err(), "accepted {bad}");
    }
}

/// NODE-SPEC 3.3: only whole numbers in [0, 2^53-1] are forwarded, as integers; the rest is left out (CWE-20).
#[test]
fn backend_timings_bounds() {
    let all = |v: Value| -> Value {
        Value::Object(
            BACKEND_TIMING_FIELDS
                .iter()
                .map(|f| (f.to_string(), v.clone()))
                .collect(),
        )
    };
    for (v, want) in [
        (json!(1500000), json!(1500000)),
        (json!(0), json!(0)),
        (json!(MAX_TIMING_NS), json!(MAX_TIMING_NS)),
        (json!(2.5e9), json!(2500000000u64)),
    ] {
        assert_eq!(
            Value::Object(backend_timings(&all(v.clone()))),
            all(want),
            "{v}"
        );
    }
    for v in [
        json!(-1),
        json!(1.5),
        json!(MAX_TIMING_NS + 1),
        json!(2f64.powi(54)),
        json!(u64::MAX),
        json!("1500000"),
        json!(true),
        json!(null),
        json!({"ns": 1}),
        json!([1]),
    ] {
        assert!(backend_timings(&all(v.clone())).is_empty(), "{v} forwarded");
    }
    assert!(backend_timings(&json!("done")).is_empty());
    assert!(backend_timings(&json!({"done": true})).is_empty());
}
