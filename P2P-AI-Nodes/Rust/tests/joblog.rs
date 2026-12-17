//! Tests of the job log lines (src/joblog.rs, NODE-SPEC 12): the shared `job_log` vectors (which gateway request ids
//! are kept, CWE-117/CWE-113), ids and outcomes only (CWE-532), a forged newline cannot start a fake line, and
//! (PRC-H-02) that in JSON mode the accepted/ended lines are objects carrying the structured fields
//! `event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest` and the timing numbers.
use p2pnode::joblog::{
    accepted_line, ended_line, gateway_request_id, job_records, set_job_json, set_job_peer_id,
};
use serde_json::{json, Value};

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors.json");
    serde_json::from_str::<Value>(&std::fs::read_to_string(p).unwrap()).unwrap()["job_log"].clone()
}

#[test]
fn gateway_request_id_vectors() {
    for c in vectors()["gateway_request_id"].as_array().unwrap() {
        assert_eq!(
            gateway_request_id(Some(&c[0])),
            c[1].as_str().unwrap(),
            "{c}"
        );
    }
    assert_eq!(gateway_request_id(None), "");
}

// PRC-H-02: in JSON mode the records are objects carrying the structured fields, not a bare message string.
#[test]
fn structured_job_log_fields_in_json_mode() {
    // Set a peer id and switch JSON on (the CLI's --log-json decision drives both).
    set_job_peer_id("peer-rust-01");
    set_job_json(true);

    let body = json!({
        "gateway_request_id": "req-a1b2c3",
        "stage_id": "stage-01",
        "model_digest": "4c9f45e346a2d7c1b8e0f9a6d2c3b4a5e6f708192a3b4c5d6e7f8091a2b3c4d5",
        "messages": "SECRET PROMPT"
    });
    let ev = json!({
        "type": "completed",
        "tokens": 7,
        "load_duration": 1200,
        "prompt_eval_duration": 340,
        "eval_duration": 5000
    });

    // Set the node's own peer id (as `register()` does) and switch JSON mode on (as the CLI's --log-json does).
    set_job_peer_id("peer-rust-01");
    set_job_json(true);

    // Build both structured records for the same job (accepted, then the terminal event).
    let (acc_s, end_s) = job_records("jx", &body, &ev);
    let acc = serde_json::from_str::<Value>(&acc_s).unwrap();
    let end = serde_json::from_str::<Value>(&end_s).unwrap();

    // Both records are JSON objects with a ts/level/msg plus the structured fields.
    assert!(acc.get("ts").map(|v| v.is_string()).unwrap_or(false));
    assert!(acc.get("msg").map(|v| v.is_string()).unwrap_or(false));
    for k in [
        "event_id",
        "peer_id",
        "job_id",
        "stage_id",
        "model_digest",
        "gateway_request_id",
    ] {
        assert!(
            acc.get(k).map(|v| v.is_string()).unwrap_or(false),
            "accepted missing {k}"
        );
    }
    assert_eq!(acc["job_id"], "jx");
    assert_eq!(acc["peer_id"], "peer-rust-01");
    assert_eq!(acc["stage_id"], "stage-01");
    assert_eq!(acc["model_digest"], body["model_digest"].as_str().unwrap());
    assert_eq!(acc["gateway_request_id"], "req-a1b2c3");

    // The ended record carries the timing fields as numbers.
    for k in [
        "duration_ms",
        "load_duration_ns",
        "prompt_eval_duration_ns",
        "eval_duration_ns",
        "tokens",
    ] {
        assert!(
            end.get(k).map(|v| v.is_number()).unwrap_or(false),
            "ended missing {k}"
        );
    }
    assert_eq!(end["tokens"], 7);
    assert_eq!(end["load_duration_ns"], 1200);

    // CWE-532: the prompt never appears in either record.
    assert!(!serde_json::to_string(&acc).unwrap().contains("SECRET"));
    assert!(!serde_json::to_string(&end).unwrap().contains("SECRET"));
}

#[test]
fn lines_hold_ids_and_outcomes_only() {
    let lines = [
        accepted_line(
            "j1",
            &json!({"gateway_request_id": "req-0123456789abcdef", "messages": "SECRET PROMPT"}),
        ),
        accepted_line("j2\nFAKE", &json!({"gateway_request_id": "bad id\n"})),
        ended_line("j1", &json!({"type": "completed", "tokens": 3})),
        ended_line(
            "j2",
            &json!({"type": "error", "error": {"code": "resource_exhausted\nX", "message": "SECRET"}}),
        ),
        ended_line("j3", &json!({"type": "error"})),
    ];
    assert_eq!(
        lines,
        [
            "job j1 accepted (gateway request req-0123456789abcdef)",
            "job j2FAKE accepted (gateway request -)",
            "job j1 ended: completed",
            "job j2 ended: error resource_exhaustedX",
            "job j3 ended: error unknown",
        ]
    );
    assert!(!lines.join("\n").contains("SECRET"));
}
