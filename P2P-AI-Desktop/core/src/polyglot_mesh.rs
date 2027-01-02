//! Polyglot Zero-Trust Centralized & Decentralized Fallback Ladder
//! (`P2P-NEXT-NET-*`). Ensures live, self-healing connectivity across multiple
//! runtimes, transports, discovery mechanisms, and backing stores.
//!
//! Security controls:
//! - Bounded JSON parsing (`MAX_MESH_DISCOVERY_BYTES`, `MAX_MESH_LIST_ENTRIES`, `CWE-400`).
//! - Allow-listed ASCII identifier characters for transport/tier names (`CWE-20`, `CWE-117`).

use serde::{Deserialize, Serialize};

pub const MAX_MESH_DISCOVERY_BYTES: usize = 64 * 1024;
pub const MAX_MESH_LIST_ENTRIES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CentralizedTransport {
    Http3Quic,
    HttpsHttp2,
    WebSocketWss,
    GrpcMtls,
    SseTunnel,
    AnycastCdn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackingStoreTier {
    RedisOptimistic,
    Postgres,
    SqliteWal,
    CrdtMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecentralizedDiscovery {
    Libp2pKademliaDht,
    MdnsLan,
    ChainBootstrapRegistry,
    NostrIpfsPeerList,
    GossipPex,
    StaticSignedSeedlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecentralizedTransport {
    DirectQuicMtls,
    WebRtcIceStun,
    TurnPeerRelay,
    StoreForwardGossip,
    TorI2pOnion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroTrustHopProof {
    pub require_mtls_or_ed25519: bool,
    pub require_canary_or_quorum: bool,
    pub max_hop_timeout_ms: u64,
}

impl Default for ZeroTrustHopProof {
    fn default() -> Self {
        Self {
            require_mtls_or_ed25519: true,
            require_canary_or_quorum: true,
            max_hop_timeout_ms: 4_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotFallbackPlan {
    pub centralized_transports: Vec<CentralizedTransport>,
    pub backing_stores: Vec<BackingStoreTier>,
    pub decentralized_discovery: Vec<DecentralizedDiscovery>,
    pub decentralized_transports: Vec<DecentralizedTransport>,
    pub zero_trust: ZeroTrustHopProof,
}

impl Default for PolyglotFallbackPlan {
    fn default() -> Self {
        Self {
            centralized_transports: vec![
                CentralizedTransport::Http3Quic,
                CentralizedTransport::HttpsHttp2,
                CentralizedTransport::WebSocketWss,
                CentralizedTransport::GrpcMtls,
                CentralizedTransport::SseTunnel,
                CentralizedTransport::AnycastCdn,
            ],
            backing_stores: vec![
                BackingStoreTier::RedisOptimistic,
                BackingStoreTier::Postgres,
                BackingStoreTier::SqliteWal,
                BackingStoreTier::CrdtMemory,
            ],
            decentralized_discovery: vec![
                DecentralizedDiscovery::Libp2pKademliaDht,
                DecentralizedDiscovery::MdnsLan,
                DecentralizedDiscovery::ChainBootstrapRegistry,
                DecentralizedDiscovery::NostrIpfsPeerList,
                DecentralizedDiscovery::GossipPex,
                DecentralizedDiscovery::StaticSignedSeedlist,
            ],
            decentralized_transports: vec![
                DecentralizedTransport::DirectQuicMtls,
                DecentralizedTransport::WebRtcIceStun,
                DecentralizedTransport::TurnPeerRelay,
                DecentralizedTransport::StoreForwardGossip,
                DecentralizedTransport::TorI2pOnion,
            ],
            zero_trust: ZeroTrustHopProof::default(),
        }
    }
}

impl PolyglotFallbackPlan {
    pub fn first_healthy_centralized(
        &self,
        unavailable: &[CentralizedTransport],
    ) -> Option<CentralizedTransport> {
        self.centralized_transports
            .iter()
            .copied()
            .find(|t| !unavailable.contains(t))
    }

    pub fn first_healthy_decentralized(
        &self,
        unavailable: &[DecentralizedTransport],
    ) -> Option<DecentralizedTransport> {
        self.decentralized_transports
            .iter()
            .copied()
            .find(|t| !unavailable.contains(t))
    }
}

fn valid_mesh_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// One transport of the ladder: whether the operator opted in to it. Not a health measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportLadderEntry {
    pub transport: String,
    pub opted_in: bool,
    pub role: String,
}

/// The gateway's discovery settings, as `/v1/admin/mesh/discovery` answers them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshDiscoveryStatus {
    pub failsafe_discovery_tiers: Vec<String>,
    pub zero_port_forward_chain: Vec<String>,
    pub first_discovery_tier: String,
    pub transport_ladder: Vec<TransportLadderEntry>,
    pub attached_nodes_online: usize,
    pub attached_nodes_total: usize,
}

impl MeshDiscoveryStatus {
    /// Parse and validate `/v1/admin/mesh/discovery` response JSON (fail-closed, `CWE-20`, `CWE-400`).
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_MESH_DISCOVERY_BYTES {
            return Err("mesh discovery response exceeds 64 KiB cap (CWE-400)".into());
        }
        let parsed: Self = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if parsed.failsafe_discovery_tiers.len() > MAX_MESH_LIST_ENTRIES
            || parsed.zero_port_forward_chain.len() > MAX_MESH_LIST_ENTRIES
            || parsed.transport_ladder.len() > MAX_MESH_LIST_ENTRIES
        {
            return Err("mesh discovery list exceeds 32-entry bound (CWE-400)".into());
        }
        if !valid_mesh_token(&parsed.first_discovery_tier) {
            return Err("invalid mesh discovery identifier (CWE-20)".into());
        }
        for t in &parsed.failsafe_discovery_tiers {
            if !valid_mesh_token(t) {
                return Err("invalid discovery tier name (CWE-20)".into());
            }
        }
        for tr in &parsed.zero_port_forward_chain {
            if !valid_mesh_token(tr) {
                return Err("invalid zero-port-forward transport name (CWE-20)".into());
            }
        }
        for h in &parsed.transport_ladder {
            if !valid_mesh_token(&h.transport)
                || !matches!(h.role.as_str(), "decentralized" | "centralized")
            {
                return Err("invalid transport ladder entry (CWE-20)".into());
            }
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladders_fail_over_cleanly_with_zero_trust() {
        let plan = PolyglotFallbackPlan::default();
        assert!(plan.zero_trust.require_mtls_or_ed25519);
        assert_eq!(
            plan.first_healthy_centralized(&[
                CentralizedTransport::Http3Quic,
                CentralizedTransport::HttpsHttp2
            ]),
            Some(CentralizedTransport::WebSocketWss)
        );
        assert_eq!(
            plan.first_healthy_decentralized(&[DecentralizedTransport::DirectQuicMtls]),
            Some(DecentralizedTransport::WebRtcIceStun)
        );
    }

    #[test]
    fn parses_mesh_discovery_telemetry_and_rejects_oversize_or_hostile() {
        let sample = r#"{
            "failsafe_discovery_tiers": ["decentralized_dht_gossip", "lan_mdns_broadcast"],
            "zero_port_forward_chain": ["lan_mdns_dev_mesh", "nexus_quic_stun"],
            "first_discovery_tier": "decentralized_dht_gossip",
            "transport_ladder": [
                {"transport": "lan_mdns_dev_mesh", "opted_in": true, "role": "decentralized"}
            ],
            "attached_nodes_online": 2,
            "attached_nodes_total": 3
        }"#;
        let parsed = MeshDiscoveryStatus::from_json_str(sample).expect("valid discovery status");
        assert_eq!(parsed.first_discovery_tier, "decentralized_dht_gossip");
        assert_eq!(parsed.attached_nodes_online, 2);
        assert_eq!(parsed.transport_ladder.len(), 1);

        let bad_role = sample.replace("\"decentralized\"", "\"evil\\nrole\"");
        assert!(MeshDiscoveryStatus::from_json_str(&bad_role).is_err());

        let too_big = " ".repeat(MAX_MESH_DISCOVERY_BYTES + 1);
        assert!(MeshDiscoveryStatus::from_json_str(&too_big).is_err());
    }
}
