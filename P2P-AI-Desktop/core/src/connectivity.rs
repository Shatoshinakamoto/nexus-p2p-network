//! connectivity -- the desktop app's Connectivity page (ADR-026 phase 5, docs/features/nat-traversal-design.md section
//! 4.9): "can others reach me?" and what this setup's connectivity agents are doing.
//!
//! Purpose: a volunteer or operator sees, without a terminal, whether this computer's network lets hole punching work
//! (the agent's NAT check), which relays and rendezvous services the setup uses, and the state the agents report in
//! their logs: the relay tunnel, the rendezvous registrations, punches, direct (QUIC or TLS over TCP) and relayed
//! connections, router mapping, and per gateway link its path, round trip, bytes and last upgrade (phase 5b).
//! Read-only: nothing here changes the setup.
//!
//! | Call | Source |
//! |---|---|
//! | [`reach_setup`] | `.env` of the setup folder (`P2P_REACH_*`, `P2P_RELAY_REACH_*`, `P2P_REACH_STUN_SERVERS`) |
//! | [`natcheck_args`] | builds `docker run ... p2p-ai/reach natcheck --json` (run by the Tauri shell) |
//! | [`parse_natcheck`] | that command's JSON |
//! | [`agent_status`] | `docker compose logs --timestamps` of `reach-agent` (gateway) or `gateway-relay` (node) |
//!
//! Inputs and trust boundaries: `.env` is the operator's own file but is still parsed through allow-lists (URLs,
//! image names), because its values become arguments (CWE-20, CWE-88). The natcheck JSON and the agents' logs come
//! from our own images, but every string is cut and cleaned before the webview sees it (CWE-117, CWE-400), and
//! address-like text in error messages is masked (CWE-359, CWE-532).
//! Security: the NAT check runs our image only, never pulled (`--pull never`, NIST SA-12), as its non-root user,
//! read-only, with no capabilities and small limits (CIS Docker 5.3, 5.10, 5.12, 5.25, 5.28); the public STUN servers
//! are asked only when the person ticks the box (decision Q2: those operators see the address, CWE-359). The public
//! address is passed to the view, which shows it only on a click.
//! Dependencies: serde, serde_json and regex (already in the crate).

use crate::observe::clean;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::sync::OnceLock;

/// The image used when `.env` names none (the same default as `compose.reach-gateway.yml`).
pub const DEFAULT_REACH_IMAGE: &str = "p2p-ai/reach:dev";
/// Most STUN servers passed to the NAT check (`p2preach natcheck` takes at most 8): up to 4 relays plus up to 4 named
/// STUN servers (`P2P_REACH_STUN_SERVERS`, ADR-032 phase 1).
const MAX_STUN: usize = 8;
/// The STUN servers TandemForge asks (`tandemforge/rooms/stun.py` DEFAULT_STUN_SERVERS), shown on the Connectivity
/// page beside the setup's own list; the same value as the "Use TandemForge template" preset in options.json.
pub const TANDEMFORGE_STUN: [&str; 4] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
    "stun.nextcloud.com:3478",
];
/// Most log lines read for the status (the shell asks for this many). SECURITY: bounded work (CWE-400).
pub const LOG_LINES: u32 = 2000;

/// The connectivity choices of this setup, from `.env`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReachSetup {
    /// The gateway side's relay (`P2P_REACH_RELAY`): its tunnel holder is the `reach-agent` container.
    pub gateway_relay: String,
    /// The gateway side's rendezvous services (`P2P_REACH_RENDEZVOUS`).
    pub gateway_rendezvous: Vec<String>,
    /// The relay name nodes dial (`P2P_REACH_NAME`), shown so the operator can match it with join files.
    pub reach_name: String,
    /// The node side's relays to its gateway (`P2P_RELAY_REACH_RELAYS`): the `gateway-relay` container uses them.
    pub node_relays: Vec<String>,
    /// The node side's rendezvous services (`P2P_RELAY_REACH_RENDEZVOUS`).
    pub node_rendezvous: Vec<String>,
    /// The reach image (`P2P_REACH_IMAGE`, else [`DEFAULT_REACH_IMAGE`]); only a plain image reference is kept.
    pub image: String,
    /// The setup's own STUN servers (`P2P_REACH_STUN_SERVERS`, setup.sh --stun-servers, ADR-032 phase 1): host:port,
    /// at most 4, asked by both agents and the NAT check beside the relays.
    pub stun: Vec<String>,
    /// Where `stun` came from (`P2P_REACH_STUN_MODE`, setup.sh --stun, ADR-037): `public` (Google, Cloudflare,
    /// Nextcloud), `custom` (typed by the person), `off`, or `""` for a setup made before ADR-037.
    /// SECURITY: allow-listed here; any other value reads as `""` (CWE-20).
    pub stun_mode: String,
    /// Volunteer relay offer (setup.sh --offer-relay, 2026-12-07): the published port (`P2P_RELAY_OFFER_PORT`), 0
    /// when this setup offers no relay. Its container is `reach-relay`.
    pub relay_offer_port: u16,
    /// The public name or IP the offered relay's certificate and URL carry (`P2P_RELAY_OFFER_NAME`), checked.
    pub relay_offer_name: String,
}

/// The last value of `key=` in `env` (later lines win, as in Compose), without quotes.
fn env_value<'a>(env: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    env.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .map(|v| v.trim().trim_matches('"'))
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // https://host[:port][/], host lower-case letters, digits, dots and dashes (the rule setup.sh applies), or a
    // volunteer relay's pinned URL https://host[:port]/pin/<64 lowercase hex> (2026-12-07, setup.sh relay_url_re).
    RE.get_or_init(|| Regex::new(r"^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*)(:([0-9]{1,5}))?(?:/|/pin/[0-9a-f]{64}/?)?$").unwrap())
}

/// A list of https URLs (comma or space separated); anything else is dropped. SECURITY: allow-list (CWE-20).
fn url_list(v: Option<&str>) -> Vec<String> {
    v.unwrap_or("")
        .split([',', ' '])
        .map(str::trim)
        .filter(|u| !u.is_empty() && u.len() <= 260 && url_re().is_match(u))
        .take(4)
        .map(str::to_string)
        .collect()
}

/// A list of STUN servers `host:port` (comma or space separated), at most 4; anything else is dropped.
/// SECURITY: allow-list, the same rule as setup.sh's stun_list_re; never starts with '-' (CWE-20, CWE-88).
fn stun_list(v: Option<&str>) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:([0-9]{1,5})$").unwrap()
    });
    v.unwrap_or("")
        .split([',', ' '])
        .map(str::trim)
        .filter(|e| {
            re.captures(e)
                .and_then(|c| c[2].parse::<u32>().ok())
                .is_some_and(|p| (1..=65535).contains(&p))
        })
        .take(4)
        .map(str::to_string)
        .collect()
}

/// A plain image reference (`name[:tag]` or `name@sha256:...`), at most 200 characters, not starting with '-'.
/// SECURITY: it becomes one `docker run` argument, so it must never read as an option (CWE-88).
pub fn image_ok(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9][a-z0-9._/-]{0,150}(:[A-Za-z0-9._-]{1,64})?(@sha256:[0-9a-f]{64})?$")
            .unwrap()
    });
    s.len() <= 200 && re.is_match(s)
}

/// Reads this setup's connectivity choices from `.env`.
pub fn reach_setup(env: &str) -> ReachSetup {
    let image = env_value(env, "P2P_REACH_IMAGE")
        .filter(|i| image_ok(i))
        .unwrap_or(DEFAULT_REACH_IMAGE)
        .to_string();
    let name = env_value(env, "P2P_REACH_NAME").unwrap_or("");
    let name_ok = name.len() <= 80
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    ReachSetup {
        gateway_relay: url_list(env_value(env, "P2P_REACH_RELAY"))
            .into_iter()
            .next()
            .unwrap_or_default(),
        gateway_rendezvous: url_list(env_value(env, "P2P_REACH_RENDEZVOUS")),
        reach_name: if name_ok {
            name.to_string()
        } else {
            String::new()
        },
        node_relays: url_list(env_value(env, "P2P_RELAY_REACH_RELAYS")),
        node_rendezvous: url_list(env_value(env, "P2P_RELAY_REACH_RENDEZVOUS")),
        image,
        stun: stun_list(env_value(env, "P2P_REACH_STUN_SERVERS")),
        stun_mode: match env_value(env, "P2P_REACH_STUN_MODE") {
            Some(m @ ("public" | "custom" | "off")) => m.to_string(),
            _ => String::new(),
        },
        // SECURITY: digits only, 1024-65535 (setup.sh's rule); anything else reads as "no relay offered" (CWE-20).
        relay_offer_port: env_value(env, "P2P_RELAY_OFFER_PORT")
            .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p >= 1024)
            .unwrap_or(0),
        relay_offer_name: env_value(env, "P2P_RELAY_OFFER_NAME")
            .filter(|n| {
                !n.is_empty()
                    && n.len() <= 253
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
            .unwrap_or("")
            .to_string(),
    }
}

/// The STUN servers of a setup: every relay also answers STUN on its own port over UDP (`p2preach relay --stun`), so
/// each relay URL becomes `host:port` (443 when the URL gives none), followed by the setup's own STUN servers. At
/// most [`MAX_STUN`], no duplicates.
pub fn stun_servers(s: &ReachSetup) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in std::iter::once(&s.gateway_relay).chain(s.node_relays.iter()) {
        if let Some(c) = url_re().captures(u) {
            let port = c.get(6).map(|m| m.as_str()).unwrap_or("443");
            let hp = format!("{}:{}", &c[1], port);
            if !out.contains(&hp) && out.len() < MAX_STUN {
                out.push(hp);
            }
        }
    }
    for hp in &s.stun {
        if !out.contains(hp) && out.len() < MAX_STUN {
            out.push(hp.clone());
        }
    }
    out
}

/// The `docker` arguments of one NAT check with `image`. `public` adds Google's and Cloudflare's STUN servers.
///
/// Security: fixed options around two checked values; `--pull never` so only an image this setup already has runs
/// (NIST SA-12); non-root, read-only, no capabilities, no new privileges, memory and process limits (CIS Docker 5.3,
/// 5.10, 5.12, 5.25, 5.28). Every server passed the URL allow-list first (CWE-88).
pub fn natcheck_args(servers: &[String], public: bool, image: &str) -> Result<Vec<String>, String> {
    if !image_ok(image) {
        return Err("the reach image name in .env is not a plain image reference".into());
    }
    if servers.is_empty() && !public {
        return Err("this setup has no relay or STUN server to ask; tick \"Also ask public STUN servers\", or add STUN servers on the Setup page".into());
    }
    let mut a: Vec<String> = [
        "run",
        "--rm",
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--user",
        "10008:10008",
        "--memory",
        "64m",
        "--pids-limit",
        "32",
        image,
        "natcheck",
        "--json",
        "--timeout",
        "5s",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if !servers.is_empty() {
        a.push("--stun".into());
        a.push(servers.join(","));
    }
    if public {
        a.push("--use-public-stun".into());
    }
    Ok(a)
}

/// One STUN server's answer in the NAT check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ServerAnswer {
    pub server: String,
    pub answered: bool,
    pub rtt_ms: i64,
    pub error: String,
}

/// One IP family's NAT check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FamilyReport {
    /// `open`, `cone`, `symmetric`, `unknown` or `no_udp` (anything else becomes `unknown`).
    pub nat: String,
    /// The public address and port the servers saw. Personal data: the view shows it only on a click (CWE-359).
    pub mapped: String,
    pub servers: Vec<ServerAnswer>,
    /// One sentence for the person: what this means for connections.
    pub meaning: String,
}

/// The NAT check for IPv4 and IPv6.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NatReport {
    pub ipv4: FamilyReport,
    pub ipv6: FamilyReport,
}

fn meaning(nat: &str) -> &'static str {
    match nat {
        "open" => "No address translation: others can reach this computer directly once its firewall allows it.",
        "cone" => "Hole punching works: connections can go direct without a forwarded port.",
        "symmetric" => "This NAT gives every destination a new port: direct paths need the other side to be easy to reach, otherwise the relay carries the traffic.",
        "no_udp" => "No STUN server answered over UDP: UDP may be blocked, so connections use a relay.",
        _ => "Only one server answered, so cone and symmetric cannot be told apart; add a second relay or ask the public servers.",
    }
}

fn family(v: Option<&Value>) -> FamilyReport {
    let Some(v) = v else {
        return FamilyReport {
            nat: "no_udp".into(),
            meaning: meaning("no_udp").into(),
            ..Default::default()
        };
    };
    let nat = match v.get("nat").and_then(Value::as_str) {
        Some(n @ ("open" | "cone" | "symmetric" | "unknown" | "no_udp")) => n.to_string(),
        _ => "unknown".into(),
    };
    let servers = v
        .get("servers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(16)
                .map(|s| ServerAnswer {
                    server: clean(s.get("server").and_then(Value::as_str).unwrap_or(""), 120),
                    answered: s
                        .get("mapped")
                        .and_then(Value::as_str)
                        .is_some_and(|m| !m.is_empty()),
                    rtt_ms: s
                        .get("rtt_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .clamp(0, 600_000),
                    error: mask_addrs(&clean(
                        s.get("error").and_then(Value::as_str).unwrap_or(""),
                        200,
                    )),
                })
                .collect()
        })
        .unwrap_or_default();
    FamilyReport {
        meaning: meaning(&nat).into(),
        nat,
        mapped: clean(v.get("mapped").and_then(Value::as_str).unwrap_or(""), 60),
        servers,
    }
}

/// Reads `p2preach natcheck --json` (`{"ipv4": Report, "ipv6": Report}`). Not that JSON: one plain error (CWE-209).
pub fn parse_natcheck(out: &str) -> Result<NatReport, String> {
    // natcheck prints indented JSON; it starts at the first line that begins with '{'. Anything Docker printed before
    // it (a pull notice) is ignored. SECURITY: bounded input (CWE-400).
    let start = out
        .match_indices('\n')
        .map(|(i, _)| i + 1)
        .chain(std::iter::once(0))
        .filter(|&i| out[i..].starts_with('{'))
        .min()
        .ok_or_else(|| "the NAT check gave no readable answer".to_string())?;
    let body = &out[start..out.len().min(start + 64 * 1024)];
    let v: Value = serde_json::from_str(body)
        .map_err(|_| "the NAT check gave no readable answer".to_string())?;
    if !v.is_object() || (v.get("ipv4").is_none() && v.get("ipv6").is_none()) {
        return Err("the NAT check gave no readable answer".into());
    }
    Ok(NatReport {
        ipv4: family(v.get("ipv4")),
        ipv6: family(v.get("ipv6")),
    })
}

/// Replaces IPv4 addresses (with an optional port) and bracketed IPv6 addresses in `s` with `<address>`.
/// SECURITY: error text from the network may carry addresses; the page shows it without them (CWE-359, CWE-532).
pub fn mask_addrs(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\b\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?\b|\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?")
            .unwrap()
    });
    re.replace_all(s, "<address>").into_owned()
}

/// One event in an agent's log: when, whether it went well, and the agent's own short reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Event {
    /// The log timestamp (RFC 3339 from `docker compose logs --timestamps`), or empty.
    pub at: String,
    pub ok: bool,
    /// The outcome or error text, masked and cut.
    pub detail: String,
}

/// One rendezvous registration's latest state (the agent numbers them 1 to 4, never names them in logs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RendezvousState {
    pub n: u32,
    pub last: Event,
}

/// What a connectivity agent's log says, read from its newest lines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AgentStatus {
    /// Reach lines found (0: no agent output yet, or not a reach agent).
    pub lines: u32,
    /// Gateway agent: the latest relay registration (`ok`) or session end (not ok).
    pub relay: Option<Event>,
    pub rendezvous: Vec<RendezvousState>,
    /// Gateway agent: punch answers given / refused or failed; node side: punches that worked / failed.
    pub punch_ok: u32,
    pub punch_failed: u32,
    pub last_punch: Option<Event>,
    /// Connections carried: over a direct path (QUIC, or TLS over TCP from phase 4b), and through the relay.
    pub direct: u32,
    pub relayed: u32,
    /// Router mapping (phase 4), when the agent uses it.
    pub portmap: Option<Event>,
    /// Node side: the path new connections take now, `quic`, `tcp` (phase 4b) or `relay` (empty: unknown).
    pub path: String,
    /// Node side, per gateway reached (phase 5b): path, round trip, bytes, since when, last upgrade attempt. At most
    /// [`MAX_LINKS`], in the order first seen.
    pub links: Vec<LinkStats>,
}

/// The most links the page lists (CWE-400: a log naming many gateways cannot grow the page without bound).
pub const MAX_LINKS: usize = 32;

/// One link from this node to a gateway, summed from the dialer's log lines (design section 4.9 "Per link").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LinkStats {
    /// The gateway id: 40 lowercase hex characters (a hash of its public key, not an address; checked, CWE-20).
    pub gateway: String,
    /// The path the latest connection or path change named: `quic`, `tcp` or `relay` (empty: none yet).
    pub path: String,
    /// Connections carried to this gateway: direct (QUIC or TLS over TCP), through the relay, and failed.
    pub direct: u32,
    pub relayed: u32,
    pub failed: u32,
    /// Bytes sent to and received from the gateway over all finished connections.
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// The latest direct round trip in milliseconds (QUIC smoothed RTT, or the TCP connect time); none if unknown.
    pub rtt_ms: Option<u32>,
    /// PRC-B-38 (2026-12-12): the latest direct connection went to a LAN address (dialer field `net=lan`: private,
    /// link-local or loopback). False for internet paths, relayed paths and older dialers that log no `net=`.
    pub lan: bool,
    /// The timestamp of the first line that named this gateway.
    pub since: String,
    /// The latest punch (upgrade to a direct path) for this gateway.
    pub last_upgrade: Option<Event>,
}

/// A gateway id as the agents log it, or `None`: exactly 40 lowercase hex characters (CWE-20).
fn gateway_id(v: Option<String>) -> Option<String> {
    v.filter(|g| {
        g.len() == 40
            && g.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The link entry for `id`, added (with `since` = `at`) when new and there is room.
fn link<'a>(
    links: &'a mut Vec<LinkStats>,
    id: Option<String>,
    at: &str,
) -> Option<&'a mut LinkStats> {
    let id = gateway_id(id)?;
    match links.iter().position(|l| l.gateway == id) {
        Some(i) => links.get_mut(i),
        None if links.len() < MAX_LINKS => {
            links.push(LinkStats {
                gateway: id,
                since: at.to_string(),
                ..Default::default()
            });
            links.last_mut()
        }
        None => None,
    }
}

/// A byte count from a log field: digits only, else 0.
fn count(v: Option<String>) -> u64 {
    v.and_then(|x| x.parse().ok()).unwrap_or(0)
}

/// The path names the agents log (`path=`), as fixed strings: anything else in a log line is ignored, so the page
/// shows only known values (CWE-20).
fn known_path(v: Option<String>) -> Option<&'static str> {
    match v.as_deref() {
        Some("quic") => Some("quic"),
        Some("tcp") => Some("tcp"),
        // Phase 7 (2026-12-07): QUIC from a TURN allocation (operator-run TURN, docs/features/turn-relay.md).
        Some("turn") => Some("turn"),
        Some("relay") => Some("relay"),
        _ => None,
    }
}

/// The value of `key=` in a log line: a bare word, or a Go-quoted string (`err="..."`), at most 200 characters.
fn field(line: &str, key: &str) -> Option<String> {
    let pat = format!(" {key}=");
    let i = line.find(pat.as_str())? + pat.len();
    let rest = &line[i..];
    let v = if let Some(q) = rest.strip_prefix('"') {
        // Up to the next unescaped quote.
        let mut out = String::new();
        let mut esc = false;
        for c in q.chars() {
            if esc {
                out.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        out
    } else {
        rest.split_whitespace().next().unwrap_or("").to_string()
    };
    Some(mask_addrs(&clean(&v, 200)))
}

/// What the volunteer relay this setup offers (`reach-relay`, setup.sh --offer-relay, 2026-12-07) reports, summed
/// from its newest log lines. Counts only: the relay logs gateway ids (hashes of public keys), never addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RelayOfferStatus {
    /// Relay lines found (0: the relay has not logged yet).
    pub lines: u32,
    /// The pinned URL the relay printed (`p2preach relay url=...`) for gateways' --gateway-relays; empty until then.
    /// SECURITY: kept only when it is exactly https://host[:port]/pin/<64 hex> (CWE-20, CWE-117).
    pub url: String,
    /// Gateways registered now (registered and not yet gone), at most [`MAX_OFFER_GATEWAYS`] counted.
    pub gateways: u32,
    /// Registrations accepted and refused (bad signature, not on the allow list, relay full).
    pub registered: u32,
    pub register_refused: u32,
    /// Node connections carried, refused (rate limit, gateway gone or busy) and failed (timeout).
    pub dials_ok: u32,
    pub dials_refused: u32,
    pub dials_failed: u32,
    /// Bytes carried over all finished connections: toward the gateways and back to the nodes.
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Punch introductions (two sides set up a direct path through the relay's help): done, and refused or failed.
    pub punches_ok: u32,
    pub punches_failed: u32,
    /// The latest refusal or failure, as the relay's fixed outcome word.
    pub last_problem: Option<Event>,
    /// Requests refused because a limit was reached (`refused:rate`, `refused:full`, `refused:no_gateway_or_busy`):
    /// ADR-026 5b operator "quota hits".
    pub quota_hits: u32,
    /// The busiest gateways by bytes carried, at most [`OFFER_TOP`] (5b: "connections and bytes per gateway").
    pub top: Vec<OfferGateway>,
}

/// One gateway the offered relay carried, for the per-gateway table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OfferGateway {
    /// The gateway id (40 lowercase hex: a hash of its public key, never an address).
    pub gateway: String,
    pub dials_ok: u32,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// How many gateways the per-gateway table of [`relay_offer_status`] shows.
pub const OFFER_TOP: usize = 20;

/// The most distinct gateways [`relay_offer_status`] tracks (CWE-400: the relay's own --max-gateways default is 64).
pub const MAX_OFFER_GATEWAYS: usize = 10_000;

/// Reads the offered relay's log (`docker compose logs --no-color --timestamps reach-relay`) into counts. Lines that
/// are not the relay's own `reach relay ...` or URL lines are ignored.
///
/// Security: every value comes through [`field`] (cleaned, addresses masked, at most 200 characters) or is a count;
/// gateway ids must be 40 lowercase hex; the URL must match the pinned-URL allow-list (CWE-20, CWE-117).
pub fn relay_offer_status(log: &str) -> RelayOfferStatus {
    static PINNED: OnceLock<Regex> = OnceLock::new();
    let pinned = PINNED.get_or_init(|| {
        Regex::new(r"^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/pin/[0-9a-f]{64}$").unwrap()
    });
    let mut st = RelayOfferStatus::default();
    let mut live: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Per-gateway counts for the table; bounded like `live` (CWE-400).
    let mut per: std::collections::HashMap<String, OfferGateway> = std::collections::HashMap::new();
    for raw in log.lines().take(LOG_LINES as usize * 2) {
        let line = raw.split_once(" | ").map(|(_, r)| r).unwrap_or(raw);
        let at = line
            .split_whitespace()
            .next()
            .filter(|t| t.len() >= 20 && t.as_bytes().get(4) == Some(&b'-') && t.contains('T'))
            .map(|t| clean(t, 40))
            .unwrap_or_default();
        if let Some(i) = line.find(" p2preach relay url=") {
            let u = line[i + " p2preach relay url=".len()..]
                .split_whitespace()
                .next()
                .unwrap_or("");
            if u.len() <= 340 && pinned.is_match(u) {
                st.url = u.to_string();
                st.lines += 1;
            }
            continue;
        }
        let Some(i) = line.find(" reach relay ") else {
            continue;
        };
        let body = &line[i..];
        let kind = field(body, "kind").unwrap_or_default();
        let outcome = field(body, "outcome").unwrap_or_default();
        let gw = gateway_id(field(body, "gateway"));
        st.lines += 1;
        if matches!(
            outcome.as_str(),
            "refused:rate" | "refused:full" | "refused:no_gateway_or_busy"
        ) {
            st.quota_hits = st.quota_hits.saturating_add(1);
        }
        let problem = |st: &mut RelayOfferStatus| {
            st.last_problem = Some(Event {
                at: at.clone(),
                ok: false,
                detail: format!("{kind}: {outcome}"),
            })
        };
        match (kind.as_str(), outcome.as_str()) {
            ("register", "ok") => {
                st.registered += 1;
                if let Some(g) = gw {
                    if live.len() < MAX_OFFER_GATEWAYS {
                        live.insert(g);
                    }
                }
            }
            ("register", _) => {
                st.register_refused += 1;
                problem(&mut st);
            }
            ("unregister", _) => {
                if let Some(g) = gw {
                    live.remove(&g);
                }
            }
            ("dial", "ok") => {
                st.dials_ok += 1;
                let (up, down) = (
                    count(field(body, "bytes_up")),
                    count(field(body, "bytes_down")),
                );
                st.bytes_up = st.bytes_up.saturating_add(up);
                st.bytes_down = st.bytes_down.saturating_add(down);
                if let Some(g) = gw.clone() {
                    if per.len() < MAX_OFFER_GATEWAYS || per.contains_key(&g) {
                        let row = per.entry(g.clone()).or_insert_with(|| OfferGateway {
                            gateway: g,
                            ..Default::default()
                        });
                        row.dials_ok += 1;
                        row.bytes_up = row.bytes_up.saturating_add(up);
                        row.bytes_down = row.bytes_down.saturating_add(down);
                    }
                }
            }
            ("dial", o) => {
                if o.starts_with("failed") {
                    st.dials_failed += 1
                } else {
                    st.dials_refused += 1
                }
                problem(&mut st);
            }
            ("punch", "ok") => st.punches_ok += 1,
            ("punch", _) => {
                st.punches_failed += 1;
                problem(&mut st);
            }
            _ => {}
        }
    }
    st.gateways = live.len() as u32;
    let mut top: Vec<OfferGateway> = per.into_values().collect();
    top.sort_by(|a, b| {
        (b.bytes_up.saturating_add(b.bytes_down))
            .cmp(&a.bytes_up.saturating_add(a.bytes_down))
            .then(b.dials_ok.cmp(&a.dials_ok))
            .then(a.gateway.cmp(&b.gateway))
    });
    top.truncate(OFFER_TOP);
    st.top = top;
    st
}

/// Reads an agent's log (`docker compose logs --no-color --timestamps`) into its current state. Lines that are not
/// the agent's own `reach ...` lines are ignored. Later lines win.
pub fn agent_status(log: &str) -> AgentStatus {
    let mut st = AgentStatus::default();
    for raw in log.lines().take(LOG_LINES as usize * 2) {
        // "service-1  | 2026-11-17T08:29:58.1Z 2026/11/17 08:29:58 reach tunnel kind=register ..."
        let line = raw.split_once(" | ").map(|(_, r)| r).unwrap_or(raw);
        let at = line
            .split_whitespace()
            .next()
            .filter(|t| t.len() >= 20 && t.as_bytes().get(4) == Some(&b'-') && t.contains('T'))
            .map(|t| clean(t, 40))
            .unwrap_or_default();
        let Some(i) = line
            .find(" reach ")
            .or_else(|| line.find(" p2preach dial "))
        else {
            continue;
        };
        let body = &line[i..];
        let what: Vec<&str> = body.split_whitespace().take(2).collect();
        let kind = field(body, "kind").unwrap_or_default();
        let outcome = field(body, "outcome").unwrap_or_default();
        let ok = outcome == "ok";
        let ev = |detail: String| Event {
            at: at.clone(),
            ok,
            detail,
        };
        st.lines += 1;
        match (what.get(1).copied().unwrap_or(""), kind.as_str()) {
            ("tunnel", "register") => st.relay = Some(ev("connected to the relay".into())),
            ("tunnel", "session") => {
                let err = field(body, "err").unwrap_or_default();
                st.relay = Some(Event {
                    at: at.clone(),
                    ok: false,
                    detail: format!("relay session ended: {err}"),
                });
            }
            ("tunnel", "connect") if ok => st.relayed += 1,
            ("quic", "stream") | ("tcp", "stream") if ok => st.direct += 1,
            ("punch", "answer") => {
                if ok {
                    st.punch_ok += 1
                } else {
                    st.punch_failed += 1
                }
                st.last_punch = Some(ev(if ok {
                    "answered".into()
                } else {
                    outcome.clone()
                }));
            }
            ("punch", "start") => {
                st.last_punch = Some(Event {
                    at: at.clone(),
                    ok: false,
                    detail: "the direct path could not start (relay only)".into(),
                })
            }
            ("dial", "punch") => {
                if let Some(l) = link(&mut st.links, field(body, "gateway"), &at) {
                    l.last_upgrade = Some(ev(if ok {
                        "direct path up".into()
                    } else {
                        "no direct path; staying on the relay".into()
                    }));
                    if ok {
                        l.path = match known_path(field(body, "path")) {
                            Some("tcp") => "tcp",
                            Some("turn") => "turn",
                            _ => "quic",
                        }
                        .into()
                    }
                }
                if ok {
                    st.punch_ok += 1;
                    // Older agents log no path= on a punch: their direct path is always QUIC.
                    st.path = match known_path(field(body, "path")) {
                        Some("tcp") => "tcp",
                        Some("turn") => "turn",
                        _ => "quic",
                    }
                    .into()
                } else {
                    st.punch_failed += 1
                }
                st.last_punch = Some(ev(if ok {
                    "direct path up".into()
                } else {
                    field(body, "err").unwrap_or(outcome.clone())
                }));
            }
            ("dial", "path") => {
                let p = known_path(field(body, "path")).unwrap_or_default();
                st.path = p.into();
                if let Some(l) = link(&mut st.links, field(body, "gateway"), &at) {
                    l.path = p.into()
                }
            }
            ("rendezvous", "register") => {
                let n: u32 = field(body, "n")
                    .and_then(|x| x.parse().ok())
                    .filter(|n| (1..=4).contains(n))
                    .unwrap_or(0);
                if n > 0 {
                    let e = ev(if ok {
                        "registered".into()
                    } else {
                        "registration failed; retrying".into()
                    });
                    match st.rendezvous.iter_mut().find(|r| r.n == n) {
                        Some(r) => r.last = e,
                        None => st.rendezvous.push(RendezvousState { n, last: e }),
                    }
                }
            }
            ("portmap", "map") => {
                // transport=tcp (phase 4b): the agent's TLS-over-TCP listener; no transport (older agents) is UDP.
                let tcp = field(body, "transport").as_deref() == Some("tcp");
                st.portmap = Some(ev(if ok {
                    let proto = match field(body, "proto").as_deref() {
                        Some("pcp") => "pcp",
                        Some("natpmp") => "natpmp",
                        _ => "",
                    };
                    if tcp {
                        format!("TCP port mapped with {proto}")
                    } else {
                        format!("mapped with {proto}")
                    }
                } else {
                    field(body, "err").unwrap_or(outcome.clone())
                }))
            }
            ("portmap", "delete") => {
                st.portmap = Some(Event {
                    at: at.clone(),
                    ok: false,
                    detail: "mapping removed".into(),
                })
            }
            _ => {
                // "p2preach dial outcome=ok path=quic ... gateway=<id>" (the dialer): count the path of each
                // connection, and per gateway its bytes and round trip (phase 5b; older dialers log no gateway=).
                if what.first() == Some(&"p2preach") {
                    let p = if ok {
                        known_path(field(body, "path"))
                    } else {
                        None
                    };
                    match p {
                        Some(p @ ("quic" | "tcp" | "turn")) => {
                            st.direct += 1;
                            st.path = p.into()
                        }
                        Some("relay") => st.relayed += 1,
                        _ => {}
                    }
                    if let Some(l) = link(&mut st.links, field(body, "gateway"), &at) {
                        match p {
                            Some(p @ ("quic" | "tcp" | "turn")) => {
                                l.direct += 1;
                                l.path = p.into();
                                // SECURITY: only the exact word "lan" counts; anything else reads as not LAN (CWE-20).
                                l.lan = field(body, "net").as_deref() == Some("lan");
                                // -1 (relayed) or text is no sample; a round trip over 10 minutes is cut.
                                if let Some(r) =
                                    field(body, "rtt_ms").and_then(|x| x.parse::<u32>().ok())
                                {
                                    l.rtt_ms = Some(r.min(600_000))
                                }
                            }
                            Some(_) => {
                                l.relayed += 1;
                                l.path = "relay".into();
                                l.lan = false
                            }
                            None if !ok => l.failed += 1,
                            None => {}
                        }
                        if p.is_some() {
                            l.bytes_up = l.bytes_up.saturating_add(count(field(body, "bytes_up")));
                            l.bytes_down = l
                                .bytes_down
                                .saturating_add(count(field(body, "bytes_down")));
                        }
                    }
                }
            }
        }
    }
    st.rendezvous.sort_by_key(|r| r.n);
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_reads_only_allowed_values() {
        let env = "P2P_REACH_RELAY=https://relay.example.org:8443/\nP2P_REACH_RENDEZVOUS=https://rv.example.org/,http://bad.example.org/\n\
                   P2P_RELAY_REACH_RELAYS=https://a.example.org/ https://-bad/\nP2P_REACH_IMAGE=--privileged\nP2P_REACH_NAME=abc.reach.p2p-ai.invalid\n\
                   P2P_REACH_STUN_SERVERS=stun.cloudflare.com:3478,-x:1,a.example.org:443,bad:0,b.example.org:99999,c.example.org:1;id,203.0.113.7:3478\n";
        let s = reach_setup(env);
        assert_eq!(s.gateway_relay, "https://relay.example.org:8443/");
        assert_eq!(s.gateway_rendezvous, vec!["https://rv.example.org/"]);
        assert_eq!(s.node_relays, vec!["https://a.example.org/"]);
        // SECURITY: an image value that reads as an option is replaced by the default (CWE-88).
        assert_eq!(s.image, DEFAULT_REACH_IMAGE);
        assert_eq!(s.reach_name, "abc.reach.p2p-ai.invalid");
        // ADR-032: only well-formed host:port entries are kept (CWE-20, CWE-88).
        assert_eq!(
            s.stun,
            vec![
                "stun.cloudflare.com:3478",
                "a.example.org:443",
                "203.0.113.7:3478"
            ]
        );
        // Relays first, then the named STUN servers, without duplicates.
        assert_eq!(
            stun_servers(&s),
            vec![
                "relay.example.org:8443",
                "a.example.org:443",
                "stun.cloudflare.com:3478",
                "203.0.113.7:3478"
            ]
        );
    }

    #[test]
    fn named_stun_servers_alone_allow_the_check() {
        let s = reach_setup(&format!(
            "P2P_REACH_STUN_SERVERS={}\n",
            TANDEMFORGE_STUN.join(",")
        ));
        assert_eq!(stun_servers(&s), TANDEMFORGE_STUN.to_vec());
        let a = natcheck_args(&stun_servers(&s), false, DEFAULT_REACH_IMAGE).unwrap();
        assert_eq!(
            a[a.iter().position(|x| x == "--stun").unwrap() + 1],
            TANDEMFORGE_STUN.join(",")
        );
        assert!(!a.iter().any(|x| x == "--use-public-stun"));
        // The constant and the options.json preset must not drift.
        let list: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/volunteer/options.json")).unwrap();
        let o = list["options"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == "stun-servers")
            .unwrap();
        assert_eq!(o["presets"][0]["value"], TANDEMFORGE_STUN.join(","));
    }

    #[test]
    fn natcheck_args_are_fixed_and_opt_in() {
        let a = natcheck_args(
            &["relay.example.org:8443".into()],
            false,
            DEFAULT_REACH_IMAGE,
        )
        .unwrap();
        for want in [
            "--pull",
            "never",
            "--read-only",
            "ALL",
            "no-new-privileges:true",
            "10008:10008",
            "natcheck",
            "--json",
        ] {
            assert!(a.iter().any(|x| x == want), "{want}");
        }
        assert!(
            !a.iter().any(|x| x == "--use-public-stun"),
            "public STUN only when asked (Q2)"
        );
        assert!(natcheck_args(&[], true, DEFAULT_REACH_IMAGE)
            .unwrap()
            .iter()
            .any(|x| x == "--use-public-stun"));
        assert!(natcheck_args(&[], false, DEFAULT_REACH_IMAGE).is_err());
        assert!(natcheck_args(&["a:1".into()], false, "-x").is_err());
        assert!(!image_ok("p2p-ai/reach:dev --privileged"));
        assert!(image_ok(&format!(
            "ghcr.io/x/reach@sha256:{}",
            "a".repeat(64)
        )));
    }

    #[test]
    fn natcheck_json_is_read_and_bounded() {
        let out = "Unable to find...\n{\"ipv4\":{\"nat\":\"cone\",\"local\":\"0.0.0.0:5000\",\"mapped\":\"203.0.113.7:5000\",\"servers\":[{\"server\":\"r.example.org:8443\",\"mapped\":\"203.0.113.7:5000\",\"rtt_ms\":12},{\"server\":\"s.example.org:3478\",\"error\":\"no answer from 198.51.100.2:3478\"}]},\"ipv6\":{\"nat\":\"weird\",\"servers\":[]}}";
        let r = parse_natcheck(out).unwrap();
        assert_eq!(r.ipv4.nat, "cone");
        assert_eq!(r.ipv4.mapped, "203.0.113.7:5000");
        assert!(r.ipv4.servers[0].answered && r.ipv4.servers[0].rtt_ms == 12);
        assert_eq!(r.ipv4.servers[1].error, "no answer from <address>");
        assert_eq!(r.ipv6.nat, "unknown");
        assert!(parse_natcheck("p2preach: no STUN server").is_err());
        // The real command's output (indented JSON, captured from p2preach natcheck against two local responders and
        // one silent port): read as such, the missing family counts as no UDP.
        let real = parse_natcheck(include_str!("../tests/data/natcheck-loopback.json")).unwrap();
        assert_eq!(real.ipv4.nat, "open");
        assert_eq!(real.ipv4.servers.len(), 3);
        assert!(real.ipv4.servers[0].answered && !real.ipv4.servers[2].answered);
        assert_eq!(real.ipv4.servers[2].error, "no answer");
        assert_eq!(real.ipv6.nat, "no_udp");
        assert!(parse_natcheck("[1,2]").is_err());
    }

    #[test]
    fn gateway_agent_log_becomes_state() {
        let log = "reach-agent-1  | 2026-11-17T08:29:58.1Z 2026/11/17 08:29:58 p2preach 0.3.0: serving gateway abc\n\
reach-agent-1  | 2026-11-17T08:29:58.2Z 2026/11/17 08:29:58 reach portmap kind=map outcome=ok proto=pcp lifetime=600s\n\
reach-agent-1  | 2026-11-17T08:29:58.3Z 2026/11/17 08:29:58 reach tunnel kind=register outcome=ok gateway=abc\n\
reach-agent-1  | 2026-11-17T08:29:58.4Z 2026/11/17 08:29:58 reach rendezvous kind=register n=2 outcome=failed retry_s=30\n\
reach-agent-1  | 2026-11-17T08:29:58.5Z 2026/11/17 08:29:58 reach rendezvous kind=register n=2 outcome=ok gateway=abc\n\
reach-agent-1  | 2026-11-17T08:29:59.0Z 2026/11/17 08:29:59 reach tunnel kind=connect port=8090 outcome=ok bytes_in=95 bytes_out=4 ms=8\n\
reach-agent-1  | 2026-11-17T08:29:59.1Z 2026/11/17 08:29:59 reach punch kind=answer outcome=ok cands=2 targets=1\n\
reach-agent-1  | 2026-11-17T08:30:20.0Z 2026/11/17 08:30:20 reach quic kind=stream port=8090 outcome=ok bytes_in=95 bytes_out=4 ms=8\n\
reach-agent-1  | 2026-11-17T08:31:00.0Z 2026/11/17 08:31:00 reach tunnel kind=session outcome=ended err=\"dial tcp 198.51.100.9:443: refused\" retry_s=2\n";
        let s = agent_status(log);
        assert_eq!(s.lines, 8);
        let relay = s.relay.unwrap();
        assert!(!relay.ok);
        assert_eq!(relay.at, "2026-11-17T08:31:00.0Z");
        // SECURITY: no address reaches the page (CWE-359).
        assert_eq!(
            relay.detail,
            "relay session ended: dial tcp <address>: refused"
        );
        assert_eq!(s.rendezvous.len(), 1);
        assert!(s.rendezvous[0].last.ok);
        assert_eq!(
            (s.punch_ok, s.punch_failed, s.direct, s.relayed),
            (1, 0, 1, 1)
        );
        assert_eq!(s.portmap.unwrap().detail, "mapped with pcp");
    }

    #[test]
    fn node_side_log_gives_the_path() {
        let log = "gateway-relay-1  | 2026-11-17T08:30:04.0Z 2026/11/17 08:30:04 reach dial kind=punch gateway=abc outcome=failed err=\"timeout: no recent network activity\"\n\
gateway-relay-1  | 2026-11-17T08:31:04.0Z 2026/11/17 08:31:04 reach dial kind=punch gateway=abc outcome=ok ms=120\n";
        let s = agent_status(log);
        assert_eq!((s.punch_ok, s.punch_failed), (1, 1));
        assert_eq!(s.path, "quic");
        let s2 = agent_status(&(log.to_string() + "gateway-relay-1  | 2026-11-17T08:40:00.0Z x reach dial kind=path gateway=abc path=relay reason=quic_closed\n"));
        assert_eq!(s2.path, "relay");
        assert_eq!(agent_status("nothing here\n").lines, 0);
    }

    #[test]
    fn tcp_direct_path_lines() {
        // Phase 4b: a punch that found the TLS-over-TCP path, its connections, the TCP mapping, and a bad path value.
        let log = "gateway-relay-1  | 2026-11-23T08:31:04.0Z x reach dial kind=punch gateway=abc outcome=ok path=tcp ms=40\n\
gateway-relay-1  | 2026-11-23T08:31:05.0Z x p2preach dial outcome=ok path=tcp bytes_up=1 bytes_down=2 ms=3\n\
reach-agent-1  | 2026-11-23T08:31:06.0Z x reach tcp kind=stream port=8090 outcome=ok bytes_in=1 bytes_out=2 ms=3\n\
reach-agent-1  | 2026-11-23T08:31:07.0Z x reach portmap kind=map transport=tcp outcome=ok proto=natpmp lifetime=600s\n";
        let s = agent_status(log);
        assert_eq!(s.path, "tcp");
        assert_eq!((s.punch_ok, s.direct), (1, 2));
        assert_eq!(s.portmap.unwrap().detail, "TCP port mapped with natpmp");
        // SECURITY: an unknown path value never reaches the page (CWE-20).
        let s = agent_status("gateway-relay-1  | 2026-11-23T08:40:00.0Z x reach dial kind=path gateway=abc path=<b>x</b> reason=y\n");
        assert_eq!(s.path, "");
    }

    #[test]
    fn per_link_stats() {
        // Phase 5b: two gateways; the first upgrades from the relay to QUIC, then falls back; the second is relay only.
        let g1 = "0123456789abcdef0123456789abcdef01234567";
        let g2 = "fedcba9876543210fedcba9876543210fedcba98";
        let log = format!(
            "gateway-relay-1  | 2026-11-23T09:00:00.0Z x p2preach dial outcome=ok path=relay rtt_ms=-1 bytes_up=10 bytes_down=20 ms=5 gateway={g1}\n\
gateway-relay-1  | 2026-11-23T09:00:01.0Z x reach dial kind=punch gateway={g1} outcome=ok path=quic ms=40\n\
gateway-relay-1  | 2026-11-23T09:00:02.0Z x p2preach dial outcome=ok path=quic rtt_ms=12 bytes_up=100 bytes_down=4000 ms=9 gateway={g1}\n\
gateway-relay-1  | 2026-11-23T09:00:03.0Z x p2preach dial outcome=failed err=\"reach: no relay\" gateway={g2}\n\
gateway-relay-1  | 2026-11-23T09:00:04.0Z x p2preach dial outcome=ok path=relay rtt_ms=-1 bytes_up=1 bytes_down=2 ms=3 gateway={g2}\n\
gateway-relay-1  | 2026-11-23T09:00:05.0Z x reach dial kind=path gateway={g1} path=relay reason=quic_closed\n"
        );
        let s = agent_status(&log);
        assert_eq!(s.links.len(), 2);
        let (a, b) = (&s.links[0], &s.links[1]);
        assert_eq!((a.gateway.as_str(), a.path.as_str()), (g1, "relay"));
        assert_eq!((a.direct, a.relayed, a.failed), (1, 1, 0));
        assert_eq!((a.bytes_up, a.bytes_down, a.rtt_ms), (110, 4020, Some(12)));
        assert_eq!(a.since, "2026-11-23T09:00:00.0Z");
        assert_eq!(a.last_upgrade.as_ref().unwrap().detail, "direct path up");
        assert_eq!(
            (b.relayed, b.failed, b.rtt_ms, b.path.as_str()),
            (1, 1, None, "relay")
        );
        assert!(b.last_upgrade.is_none());
        // The totals still count every connection.
        assert_eq!((s.direct, s.relayed), (1, 2));
    }

    #[test]
    fn lan_path_is_told_apart() {
        // PRC-B-38: net=lan marks a direct path to a LAN address; net=wan, no net= (older dialers), a relayed line or
        // a forged word all read as not LAN.
        let g = "0123456789abcdef0123456789abcdef01234567";
        let line = |path: &str, net: &str| {
            format!("gateway-relay-1  | 2026-12-12T09:00:02.0Z x p2preach dial outcome=ok path={path} rtt_ms=1 bytes_up=1 bytes_down=1 ms=1 gateway={g}{net}\n")
        };
        assert!(agent_status(&line("quic", " net=lan")).links[0].lan);
        assert!(agent_status(&line("tcp", " net=lan")).links[0].lan);
        assert!(!agent_status(&line("quic", " net=wan")).links[0].lan);
        assert!(!agent_status(&line("quic", "")).links[0].lan);
        assert!(!agent_status(&line("quic", " net=LAN<b>")).links[0].lan);
        let both = line("quic", " net=lan") + &line("relay", " net=wan");
        let l = &agent_status(&both).links[0];
        assert!(!l.lan && l.path == "relay");
    }

    #[test]
    fn turn_path_is_known() {
        // Phase 7 (operator-run TURN): a punch and a connection over a TURN allocation show as "turn".
        let g = "0123456789abcdef0123456789abcdef01234567";
        let log = format!(
            "gateway-relay-1  | 2026-12-07T09:00:01.0Z x reach dial kind=punch gateway={g} outcome=ok path=turn ms=90\n\
gateway-relay-1  | 2026-12-07T09:00:02.0Z x p2preach dial outcome=ok path=turn rtt_ms=30 bytes_up=10 bytes_down=20 ms=9 gateway={g}\n"
        );
        let s = agent_status(&log);
        assert_eq!((s.path.as_str(), s.direct, s.punch_ok), ("turn", 1, 1));
        assert_eq!(
            (s.links[0].path.as_str(), s.links[0].rtt_ms),
            ("turn", Some(30))
        );
    }

    #[test]
    fn link_ids_are_checked_and_bounded() {
        // SECURITY: only 40-hex ids make a link (CWE-20): no short ids, no upper case, no markup, no addresses.
        for bad in [
            "abc",
            "0123456789ABCDEF0123456789abcdef01234567",
            "<b>0123456789abcdef0123456789abcdef0123</b>",
            "10.0.0.1:443",
        ] {
            let s = agent_status(&format!("x | 2026-11-23T09:00:00.0Z x p2preach dial outcome=ok path=quic rtt_ms=1 bytes_up=1 bytes_down=1 ms=1 gateway={bad}\n"));
            assert!(s.links.is_empty(), "{bad} made a link");
            assert_eq!(s.direct, 1);
        }
        // SECURITY: a log naming many gateways lists at most MAX_LINKS (CWE-400); huge numbers saturate, never wrap.
        let mut log = String::new();
        for i in 0..(MAX_LINKS + 10) {
            log += &format!("x | 2026-11-23T09:00:00.0Z x p2preach dial outcome=ok path=relay rtt_ms=-1 bytes_up=18446744073709551615 bytes_down=1 ms=1 gateway={i:040x}\n");
        }
        log += &format!("x | 2026-11-23T09:00:00.0Z x p2preach dial outcome=ok path=relay rtt_ms=-1 bytes_up=5 bytes_down=1 ms=1 gateway={:040x}\n", 0);
        let s = agent_status(&log);
        assert_eq!(s.links.len(), MAX_LINKS);
        assert_eq!(s.links[0].bytes_up, u64::MAX);
    }

    #[test]
    fn relay_offer_counts_gateways_dials_and_keeps_only_a_pinned_url() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let pin = "c".repeat(64);
        let log = format!(
            "reach-relay-1  | 2026-12-07T08:00:00.0Z 2026/12/07 08:00:00 p2preach relay url=https://203.0.113.7:9443/pin/{pin}\n\
reach-relay-1  | 2026-12-07T08:00:01.0Z x reach relay kind=register gateway={a} outcome=ok\n\
reach-relay-1  | 2026-12-07T08:00:02.0Z x reach relay kind=register gateway={b} outcome=ok\n\
reach-relay-1  | 2026-12-07T08:00:03.0Z x reach relay kind=register outcome=refused:signature\n\
reach-relay-1  | 2026-12-07T08:00:04.0Z x reach relay kind=dial gateway={a} outcome=ok bytes_up=100 bytes_down=2000 ms=5\n\
reach-relay-1  | 2026-12-07T08:00:05.0Z x reach relay kind=dial gateway={a} outcome=refused:rate\n\
reach-relay-1  | 2026-12-07T08:00:06.0Z x reach relay kind=dial gateway={b} outcome=failed:timeout\n\
reach-relay-1  | 2026-12-07T08:00:07.0Z x reach relay kind=punch gateway={a} outcome=ok\n\
reach-relay-1  | 2026-12-07T08:00:08.0Z x reach relay kind=unregister gateway={b}\n"
        );
        let st = relay_offer_status(&log);
        assert_eq!(st.url, format!("https://203.0.113.7:9443/pin/{pin}"));
        assert_eq!((st.gateways, st.registered, st.register_refused), (1, 2, 1));
        assert_eq!((st.dials_ok, st.dials_refused, st.dials_failed), (1, 1, 1));
        assert_eq!((st.bytes_up, st.bytes_down, st.punches_ok), (100, 2000, 1));
        // 5b operator stats: one quota hit (refused:rate), one row per gateway that carried traffic.
        assert_eq!(st.quota_hits, 1);
        assert_eq!(st.top.len(), 1);
        assert_eq!(
            (
                st.top[0].gateway.as_str(),
                st.top[0].dials_ok,
                st.top[0].bytes_down
            ),
            (a.as_str(), 1, 2000)
        );
        let p = st.last_problem.unwrap();
        assert_eq!(p.detail, "dial: failed:timeout");
        // SECURITY: a URL line of any other shape is ignored (CWE-117).
        let bad = relay_offer_status(
            "x 2026-12-07T08:00:00.0Z p2preach relay url=https://evil.example/<script>\n",
        );
        assert!(bad.url.is_empty());
        assert_eq!(relay_offer_status("").lines, 0);
    }

    #[test]
    fn reach_setup_reads_the_relay_offer_and_pinned_relays() {
        let pin = "d".repeat(64);
        let env = format!(
            "P2P_RELAY_OFFER_PORT=9443\nP2P_RELAY_OFFER_NAME=relay.example.org\nP2P_RELAY_REACH_RELAYS=https://203.0.113.7:9443/pin/{pin}\n"
        );
        let s = reach_setup(&env);
        assert_eq!(
            (s.relay_offer_port, s.relay_offer_name.as_str()),
            (9443, "relay.example.org")
        );
        assert_eq!(s.node_relays.len(), 1);
        // The pinned relay also answers STUN on its own port.
        assert_eq!(stun_servers(&s), vec!["203.0.113.7:9443".to_string()]);
        for bad in ["80", "x", "70000", "-1"] {
            assert_eq!(
                reach_setup(&format!("P2P_RELAY_OFFER_PORT={bad}\n")).relay_offer_port,
                0
            );
        }
        assert!(reach_setup("P2P_RELAY_OFFER_NAME=a b\n")
            .relay_offer_name
            .is_empty());
    }
}
