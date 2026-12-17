//! Tests of the opt-in JSON logs (src/logjson.rs, PRC-B-17): fields ts/level/msg, one line per call, log injection
//! cannot forge a second line (CWE-117), only the flag or env "1" enables the mode.
use p2pnode::logjson::{json_line, wanted};

#[test]
fn fields_and_timestamp() {
    let l = json_line("warn", "hello", 86_400 + 3_661, 7);
    let v: serde_json::Value = serde_json::from_str(&l).unwrap();
    assert_eq!(v["ts"], "1970-01-02T01:01:01.007Z");
    assert_eq!(v["level"], "warn");
    assert_eq!(v["msg"], "hello");
    assert_eq!(v.as_object().unwrap().len(), 3);
}

#[test]
fn leap_day_timestamp() {
    // 2024-02-29T12:00:00Z = 1709208000
    assert!(json_line("info", "x", 1_709_208_000, 0).contains("2024-02-29T12:00:00.000Z"));
}

#[test]
fn injection_is_one_line() {
    let evil = "a\"\r\n{\"ts\":\"x\",\"level\":\"error\",\"msg\":\"forged\"}\u{0}\u{1b}[31m\u{2028}\u{2029}\u{7f}";
    let l = json_line("info", &format!("peer said {evil}"), 0, 0);
    assert!(!l
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}'));
    let v: serde_json::Value = serde_json::from_str(&l).unwrap();
    assert_eq!(v["msg"], format!("peer said {evil}"));
}

#[test]
fn wanted_allow_list() {
    assert!(!wanted(false, Some("yes")));
    assert!(!wanted(false, None));
    assert!(wanted(false, Some("1")));
    assert!(wanted(true, None));
}
