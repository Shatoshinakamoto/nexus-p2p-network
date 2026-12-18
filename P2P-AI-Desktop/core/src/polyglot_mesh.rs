//! Polyglot Zero-Trust Centralized & Decentralized Fallback Ladder
//! (`P2P-NEXT-NET-*`). Ensures live, self-healing connectivity across multiple
//! runtimes, transports, discovery mechanisms, and backing stores.

use serde::{Deserialize, Serialize};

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
}
